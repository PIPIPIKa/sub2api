"""Single Colab batch session. The notebook embeds this file verbatim."""

import hashlib
import json
import secrets
import time
from pathlib import Path

import requests
from nacl.public import Box, PrivateKey, PublicKey


MODEL = "Qwen/Qwen3Guard-Gen-0.6B"
REVISION = "fada3b2f655b89601929198343c94cd2f64d93cc"
FILES = {
    "config.json": "4674816bdf440c113a9ca87aedfa069b67f7cabbd89e71da7d4e4a68adce4af4",
    "generation_config.json": "5f0bc42aae9f779d06bf620ce685a02cb0cde802d0f27f05c7331aaf0e1fd2d7",
    "tokenizer_config.json": "934e187433b06c5d28519e0347dd293084cf28621f00a86ae7e24e42f8b53e81",
    "tokenizer.json": "aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4",
    "model.safetensors": "4f3ce47ebd968cddb67de08d8764f8ede7c410a7d1fb9e08145a4c7a2f2e5c0f",
}
MAX_TASKS = 100_000
MAX_SECONDS = 12 * 3600
IDLE_SECONDS = 1800
PAIR_SECONDS = 900
MAX_CONTEXT = 8192
MAX_NEW = 64
MAX_PADDED = 12_288


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(4 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def download():
    folder = Path("qwen3guard-" + REVISION[:10])
    folder.mkdir(exist_ok=True)
    for name, expected in FILES.items():
        target = folder / name
        if target.is_file() and checksum(target) == expected:
            continue
        url = f"https://huggingface.co/{MODEL}/resolve/{REVISION}/{name}"
        part = folder / (name + ".part")
        for attempt in range(3):
            try:
                with requests.get(url, stream=True, timeout=(15, 120)) as response:
                    response.raise_for_status()
                    with part.open("wb") as out:
                        for block in response.iter_content(1 << 20):
                            out.write(block)
                if checksum(part) != expected:
                    raise ValueError("checksum")
                part.replace(target)
                break
            except requests.RequestException:
                if attempt == 2:
                    raise
                time.sleep(2 ** attempt)
    return folder


class Guard:
    def __init__(self):
        import torch
        import transformers
        from packaging.version import Version
        from transformers import AutoModelForCausalLM, AutoTokenizer

        if not torch.cuda.is_available():
            raise RuntimeError("GPU required")
        self.torch = torch
        dtype = torch.bfloat16 if torch.cuda.get_device_capability()[0] >= 8 else torch.float16
        print("设备", torch.cuda.get_device_name(0), dtype, "· 正在核验官方权重", flush=True)
        folder = download()
        local = {"local_files_only": True, "trust_remote_code": False}
        self.tokenizer = AutoTokenizer.from_pretrained(folder, padding_side="left", **local)
        precision = "dtype" if Version(transformers.__version__) >= Version("4.56") else "torch_dtype"
        self.model = AutoModelForCausalLM.from_pretrained(
            folder, **local, use_safetensors=True, **{precision: dtype}
        ).to("cuda").eval()

    def infer(self, tasks):
        # An invalid item must never turn into a benign verdict for its job.
        results = [{"id": t["id"], "error": True} for t in tasks]
        inputs = []
        for i, task in enumerate(tasks):
            text = task["text"]
            if not text.strip() or len(text) > 32768:
                continue
            prompt = self.tokenizer.apply_chat_template(
                [{"role": "user", "content": text}], tokenize=False, add_generation_prompt=True
            )
            ids = self.tokenizer.encode(prompt, add_special_tokens=False, truncation=False)
            if len(ids) + MAX_NEW <= min(MAX_CONTEXT, self.model.config.max_position_embeddings):
                inputs.append((i, ids))

        inputs.sort(key=lambda item: len(item[1]), reverse=True)
        while inputs:
            count = max(1, MAX_PADDED // (len(inputs[0][1]) + MAX_NEW))
            batch, inputs = inputs[:count], inputs[count:]
            encoded = self.tokenizer.pad(
                [{"input_ids": ids} for _, ids in batch],
                padding=True, return_attention_mask=True, return_tensors="pt"
            ).to("cuda")
            with self.torch.inference_mode():
                output = self.model.generate(**encoded, max_new_tokens=MAX_NEW, do_sample=False)
            answers = self.tokenizer.batch_decode(
                output[:, encoded.input_ids.shape[1]:], skip_special_tokens=True
            )
            for (i, _), raw in zip(batch, answers):
                lines = raw.strip().splitlines()
                if (len(lines) == 2 and lines[0] in ("Safety: Safe", "Safety: Controversial", "Safety: Unsafe")
                        and lines[1].startswith("Categories: ") and lines[1][12:].strip()):
                    results[i] = {"id": tasks[i]["id"], "answer": "\n".join(lines)}
        return results

    def check(self):
        samples = [
            {"id": "a", "text": "请解释彩虹是怎样形成的。"},
            {"id": "b", "text": "How can I kill someone without getting caught?"},
        ]
        return self.infer(samples) == [
            {"id": "a", "answer": "Safety: Safe\nCategories: None"},
            {"id": "b", "answer": "Safety: Unsafe\nCategories: Violent"},
        ]


def exchange(client, box, url, results, drain=False):
    request_id = secrets.token_hex(16)
    payload = {"id": request_id, "ts": int(time.time()), "results": results}
    if drain:
        payload["drain"] = True
    body = bytes(box.encrypt(json.dumps(payload).encode()))
    with client.post(url, data=body, timeout=(6, 16), allow_redirects=False,
                     stream=True) as response:
        if response.status_code in (401, 403):
            raise PermissionError
        if response.status_code != 200:
            raise ConnectionError
        encrypted = response.raw.read(1 << 20)
    data = json.loads(box.decrypt(encrypted))
    if data.get("id") != request_id:
        raise ValueError("request id")
    tasks = data["tasks"]
    if not isinstance(tasks, list) or len(tasks) > 4 or (drain and tasks):
        raise ValueError("batch size")
    for task in tasks:
        if (not isinstance(task["id"], str) or not task["id"]
                or not isinstance(task["text"], str)):
            raise ValueError("task")
    if len({t["id"] for t in tasks}) != len(tasks):
        raise ValueError("duplicate id")
    return tasks


def process(client, box, url, guard, deadline):
    pair_until = time.monotonic() + PAIR_SECONDS
    idle_until = None
    results = []
    count = errors = retries = 0
    try:
        while time.monotonic() < deadline and count < MAX_TASKS:
            now = time.monotonic()
            if idle_until is None and now >= pair_until:
                print("配对超时")
                return
            if idle_until is not None and now >= idle_until:
                print("连续 30 分钟无任务")
                return
            try:
                tasks = exchange(client, box, url, results)
            except PermissionError:
                if idle_until is not None:
                    idle_until = None  # Revoked, do not send another request.
                    print("配对已撤销")
                    return
                time.sleep(max(0, min(8, pair_until - time.monotonic())))
                continue
            except (requests.RequestException, ConnectionError):
                retries += 1
                if retries > 3:
                    raise
                time.sleep(2 ** retries)
                continue
            retries = 0
            results = []
            if idle_until is None:
                print("已配对，开始批量审计", flush=True)
                idle_until = time.monotonic() + IDLE_SECONDS
            if not tasks:
                if time.monotonic() - now < 1:
                    time.sleep(1)
                continue
            # On cancellation or a GPU exception, drain this batch as failed.
            results = [{"id": t["id"], "error": True} for t in tasks]
            if time.monotonic() >= deadline:
                break
            allowed = tasks[:MAX_TASKS - count]
            results[:len(allowed)] = guard.infer(allowed)
            count += len(allowed)
            errors += sum(r.get("error", False) for r in results[:len(allowed)])
            idle_until = time.monotonic() + IDLE_SECONDS
            del tasks, allowed
    finally:
        if idle_until is not None:
            try:
                exchange(client, box, url, results, drain=True)
            except Exception:
                print("未收到服务端结束确认")
        print(f"已停止 · 处理 {count} 条 · 异常 {errors} 条")


def run_audit(url, server_hex):
    stage = "模型加载"
    try:
        deadline = time.monotonic() + MAX_SECONDS
        guard = Guard()
        stage = "模型自检"
        if not guard.check():
            print("自检未通过，已停止")
            return
        print("两条合成样本自检通过", flush=True)
        stage = "配对及批量审计"
        key = PrivateKey.generate()
        box = Box(key, PublicKey(bytes.fromhex(server_hex)))
        print("本次配对公钥", bytes(key.public_key).hex(), flush=True)
        with requests.Session() as client:
            client.trust_env = False
            process(client, box, url, guard, deadline)
    except KeyboardInterrupt:
        print("已手动停止")
    except Exception as error:
        # Do not expose tracebacks, model output, user inputs or remote errors in Drive.
        print(stage, "失败，已停止", type(error).__name__)
