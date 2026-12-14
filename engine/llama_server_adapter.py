"""
Subprocess adapter for official llama.cpp `llama-server` binary (e.g. Windows
Vulkan or AVX2 builds).

Used automatically as a resilient fallback when in-process `llama-cpp-python`
raises a hardware/instruction-set error (such as Windows 0xC000001D /
STATUS_ILLEGAL_INSTRUCTION on AVX2-only CPUs like AMD Zen 2 when prebuilt
wheels assume AVX-512), or when explicitly requested via FORTIS_USE_LLAMA_SERVER=1.

Exposes the same `create_chat_completion(...)` interface expected by
`engine/llama_engine.py`, so chat, streaming, report generation, and all
existing offline unit tests work unchanged.
"""
import atexit
import json
import logging
import os
import socket
import subprocess
import time
from typing import Dict, Iterator, List, Optional

import requests

from core.config import DATA_DIR

logger = logging.getLogger(__name__)


def find_llama_server_binary() -> Optional[str]:
    """Locate `llama-server.exe` (or `llama-server`) via env override or
    under `%APPDATA%\\Fortis\\llama-server`."""
    env_bin = os.getenv("FORTIS_LLAMA_SERVER_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    exe = "llama-server.exe" if os.name == "nt" else "llama-server"
    candidate = os.path.join(DATA_DIR, "llama-server", exe)
    if os.path.isfile(candidate):
        return candidate
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LlamaServerAdapter:
    """Drop-in replacement for `llama_cpp.Llama` backed by a managed local
    `llama-server` process (supports Vulkan GPU offload on AMD/Intel/NVIDIA
    and dynamic CPU dispatch without AVX-512 crashes)."""

    supports_json_object = True

    def __init__(
        self,
        model_path: str,
        n_ctx: int = 8192,
        n_gpu_layers: int = 99,
        n_threads: int = 4,
        binary_path: Optional[str] = None,
        startup_timeout: float = 90.0,
    ) -> None:
        self.binary_path = binary_path or find_llama_server_binary()
        if not self.binary_path:
            raise FileNotFoundError("llama-server binary not found")
        self.model_path = model_path
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._proc: Optional[subprocess.Popen] = None

        cmd = [
            self.binary_path,
            "--model", model_path,
            "--host", "127.0.0.1",
            "--port", str(self.port),
            "--ctx-size", str(n_ctx),
            "--n-gpu-layers", str(n_gpu_layers),
            "--threads", str(max(1, n_threads)),
            "--reasoning-budget", "0",
        ]
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        logger.info("Starting llama-server fallback on %s (%s)", self.base_url, os.path.basename(model_path))
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=creationflags,
        )
        atexit.register(self.close)
        self._wait_ready(startup_timeout)

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                err = ""
                try:
                    if self._proc.stderr:
                        err = self._proc.stderr.read().decode("utf-8", errors="replace")[-500:]
                except Exception:
                    pass
                raise RuntimeError(f"llama-server exited early (code {self._proc.returncode}): {err}")
            try:
                r = requests.get(f"{self.base_url}/health", timeout=1.0)
                if r.status_code == 200:
                    return
            except requests.RequestException:
                pass
            time.sleep(0.3)
        self.close()
        raise TimeoutError(f"llama-server did not become ready within {timeout:.0f}s")

    def create_chat_completion(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int = 2048,
        temperature: float = 0.2,
        stop: Optional[List[str]] = None,
        stream: bool = False,
        response_format: Optional[Dict[str, str]] = None,
    ):
        payload: dict = {
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "repeat_penalty": 1.1,
            "stream": stream,
        }
        if response_format:
            payload["response_format"] = response_format
        if stop:
            # llama-server handles Qwen3.5 reasoning tags natively; passing
            # "</think>" as a stop token truncates output before the answer.
            filtered_stop = [s for s in stop if s != "</think>"]
            if filtered_stop:
                payload["stop"] = filtered_stop

        url = f"{self.base_url}/v1/chat/completions"
        if not stream:
            resp = requests.post(url, json=payload, timeout=300)
            resp.raise_for_status()
            return resp.json()

        return self._stream_events(url, payload)

    def _stream_events(self, url: str, payload: dict) -> Iterator[dict]:
        with requests.post(url, json=payload, stream=True, timeout=300) as resp:
            resp.raise_for_status()
            for raw_line in resp.iter_lines(decode_unicode=True):
                if not raw_line:
                    continue
                line = raw_line.strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    yield json.loads(data)
                except json.JSONDecodeError:
                    continue

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
