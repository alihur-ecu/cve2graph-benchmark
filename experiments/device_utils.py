"""Device selection helpers for CPU / CUDA / Intel XPU (iGPU)."""

from __future__ import annotations


def resolve_device(requested: str | None = None) -> str:
    """Return ``cpu``, ``cuda``, or ``xpu``."""
    import torch

    if requested and requested not in ("auto", ""):
        if requested == "xpu":
            if not hasattr(torch, "xpu") or not torch.xpu.is_available():
                raise SystemExit("XPU requested but torch.xpu.is_available() is False")
            torch.xpu.set_device(0)
            return "xpu"
        if requested == "cuda":
            if not torch.cuda.is_available():
                raise SystemExit("CUDA requested but torch.cuda.is_available() is False")
            return "cuda"
        if requested == "cpu":
            return "cpu"
        raise SystemExit(f"Unknown device: {requested!r}")

    if torch.cuda.is_available():
        return "cuda"
    if hasattr(torch, "xpu") and torch.xpu.is_available():
        torch.xpu.set_device(0)
        return "xpu"
    return "cpu"


def print_device_info(device: str) -> None:
    import torch

    print(f"Device: {device}")
    if device == "xpu":
        props = torch.xpu.get_device_properties(0)
        print(f"  XPU: {props.name}, total memory ~{props.total_memory / 2**30:.1f} GiB")
    elif device == "cuda":
        props = torch.cuda.get_device_properties(0)
        print(f"  GPU: {props.name}, total memory ~{props.total_memory / 2**30:.1f} GiB")
