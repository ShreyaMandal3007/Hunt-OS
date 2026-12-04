#!/usr/bin/env python3
"""
Hunt OS - PyTorch Syscall Anomaly Detector Trainer (LSTM + N-Gram -> Int8 Rust Array)
Trains a PyTorch LSTM + Bigram transition detector on collected Hunt OS
benign vs anomalous syscall traces, applies symmetric int8 post-training
quantization, and exports weights strictly as `i8` Rust arrays for the
userland Ring 3 anomaly detector service (`userland/anomaly_service`).
"""

import argparse
import json
import os
import torch
import torch.nn as nn

# Syscall Vocabulary (8 tokens)
# 0: SYS_WRITE (0x5F), 1: SYS_GETPID (0x60), 2: SYS_TIME (0x51), 3: SYS_CAP_IDENTIFY (0x06),
# 4: SYS_READ (0x62), 5: SYS_EXIT (0x61), 6: SYS_SENSOR_OPEN (0x63), 7: UNKNOWN/OOB
VOCAB_SIZE = 8
HIDDEN_DIM = 8
SEQ_LEN = 8


class SyscallLstmDetector(nn.Module):
    def __init__(self):
        super().__init__()
        self.emb = nn.Embedding(VOCAB_SIZE, HIDDEN_DIM)
        self.lstm = nn.LSTM(HIDDEN_DIM, HIDDEN_DIM, batch_first=True)
        self.fc = nn.Linear(HIDDEN_DIM, 1)

    def forward(self, x):
        e = self.emb(x)
        _, (h_n, _) = self.lstm(e)
        return self.fc(h_n.squeeze(0)).squeeze(-1)


def generate_dataset(traces_jsonl: str = "ml/collected_clean_traces.jsonl"):
    # Load genuine collected traces from live Hunt OS QEMU boots when available
    benign_templates = []
    if os.path.exists(traces_jsonl):
        with open(traces_jsonl, "r", encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line.strip())
                toks = [int(t) for t in rec.get("tokens", []) if 0 <= int(t) < VOCAB_SIZE]
                if len(toks) >= 6:
                    # Pad/slice to SEQ_LEN=8 benign window
                    win = (toks + [5] * SEQ_LEN)[:SEQ_LEN]
                    benign_templates.append(win)
                    # Slide overlapping clean windows for multi-step coverage
                    if len(toks) > SEQ_LEN:
                        benign_templates.append(toks[-SEQ_LEN:])

    # Augment with canonical normal libc-lite boot sequences if corpus has fewer than 4 distinct windows
    if len(benign_templates) < 4:
        benign_templates.extend([
            [0, 1, 2, 3, 0, 0, 5, 5],
            [0, 1, 2, 0, 4, 0, 5, 5],
            [0, 2, 3, 0, 1, 0, 5, 5],
            [0, 4, 0, 1, 2, 3, 0, 5],
        ])

    # Anomalous traces: repeated sensitive sensor probes (6) or unknown/bad syscalls (7)
    anomalous_templates = [
        [0, 6, 6, 6, 7, 6, 7, 5],
        [0, 1, 6, 6, 6, 6, 5, 5],
        [7, 7, 6, 3, 6, 7, 6, 5],
        [0, 7, 7, 7, 6, 6, 7, 5],
        [6, 6, 7, 7, 6, 6, 7, 5],
    ]

    xs, ys = [], []
    for _ in range(40):
        for t in benign_templates:
            xs.append(t)
            ys.append(0.0)
        for t in anomalous_templates:
            xs.append(t)
            ys.append(1.0)
    return torch.tensor(xs, dtype=torch.long), torch.tensor(ys, dtype=torch.float32), benign_templates, anomalous_templates


def build_ngram_bigram_matrix(benign_traces, anomalous_traces):
    # Compute smooth log-odds bigram transition penalty matrix (prev -> next) quantized to i8
    benign_counts = [[1.0 for _ in range(VOCAB_SIZE)] for _ in range(VOCAB_SIZE)]
    anom_counts = [[1.0 for _ in range(VOCAB_SIZE)] for _ in range(VOCAB_SIZE)]
    for tr in benign_traces:
        for a, b in zip(tr, tr[1:]):
            benign_counts[a][b] += 10.0
    for tr in anomalous_traces:
        for a, b in zip(tr, tr[1:]):
            anom_counts[a][b] += 10.0

    import math
    mat = [[0 for _ in range(VOCAB_SIZE)] for _ in range(VOCAB_SIZE)]
    for i in range(VOCAB_SIZE):
        for j in range(VOCAB_SIZE):
            ratio = math.log(anom_counts[i][j] / benign_counts[i][j])
            mat[i][j] = max(-64, min(64, int(round(ratio * 16.0))))
    return mat


def quantize_i8(tensor: torch.Tensor):
    t = tensor.detach().cpu().float()
    max_abs = float(t.abs().max().item())
    if max_abs < 1e-8:
        return [0] * t.numel(), 1.0
    scale = max_abs / 127.0
    q = torch.clamp(torch.round(t / scale), -127, 127).to(torch.int8).reshape(-1).tolist()
    return q, scale


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out",
        default="userland/anomaly_service/src/weights.rs",
        help="Output Rust module path for exported int8 weights",
    )
    parser.add_argument(
        "--traces",
        default="ml/collected_clean_traces.jsonl",
        help="Path to JSONL traces collected from live Hunt OS QEMU runs",
    )
    args = parser.parse_args()

    torch.manual_seed(2026)
    x, y, benign_t, anom_t = generate_dataset(args.traces)
    model = SyscallLstmDetector()
    opt = torch.optim.Adam(model.parameters(), lr=0.04)
    loss_fn = nn.BCEWithLogitsLoss()

    for _epoch in range(180):
        opt.zero_grad()
        logits = model(x)
        loss = loss_fn(logits, y)
        loss.backward()
        opt.step()

    with torch.no_grad():
        preds = (torch.sigmoid(model(x)) >= 0.5).float()
        acc = float((preds == y).float().mean().item())
    print(f"[PYTORCH] Syscall LSTM training accuracy: {acc * 100.0:.2f}%")
    assert acc >= 0.99, f"Expected >=99% accuracy, got {acc}"

    # Export quantized i8 parameters (LSTM weight_ih + weight_hh + emb + fc + bigram n-gram LUT)
    emb_q, emb_scale = quantize_i8(model.emb.weight)
    w_ih_q, w_ih_scale = quantize_i8(model.lstm.weight_ih_l0)
    w_hh_q, w_hh_scale = quantize_i8(model.lstm.weight_hh_l0)
    b_lstm_q, b_scale = quantize_i8(model.lstm.bias_ih_l0 + model.lstm.bias_hh_l0)
    fc_w_q, fc_w_scale = quantize_i8(model.fc.weight)
    fc_b_q, fc_b_scale = quantize_i8(model.fc.bias)
    bigram_q = build_ngram_bigram_matrix(benign_t, anom_t)

    def fmt_i8(arr):
        return ", ".join(str(int(v)) for v in arr)

    def to_q12(v):
        return max(1, int(round(v * 4096.0)))

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("// AUTO-GENERATED BY `ml/train_syscall_anomaly.py` (PyTorch CPU -> Int8 Quantized)\n")
        f.write("// Inference runs strictly in Ring 3 userland service (`anomaly_service`). Flag only; never kill.\n\n")
        f.write(f"pub const VOCAB_SIZE: usize = {VOCAB_SIZE};\n")
        f.write(f"pub const HIDDEN_DIM: usize = {HIDDEN_DIM};\n")
        f.write(f"pub const EMB_SCALE_Q12: i32 = {to_q12(emb_scale)};\n")
        f.write(f"pub const W_IH_SCALE_Q12: i32 = {to_q12(w_ih_scale)};\n")
        f.write(f"pub const W_HH_SCALE_Q12: i32 = {to_q12(w_hh_scale)};\n")
        f.write(f"pub const BIAS_SCALE_Q12: i32 = {to_q12(b_scale)};\n")
        f.write(f"pub const FC_W_SCALE_Q12: i32 = {to_q12(fc_w_scale)};\n")
        f.write(f"pub const FC_B_SCALE_Q12: i32 = {to_q12(fc_b_scale)};\n\n")
        f.write(f"pub static EMB_WEIGHT_I8: [i8; {len(emb_q)}] = [{fmt_i8(emb_q)}];\n")
        f.write(f"pub static LSTM_W_IH_I8: [i8; {len(w_ih_q)}] = [{fmt_i8(w_ih_q)}];\n")
        f.write(f"pub static LSTM_W_HH_I8: [i8; {len(w_hh_q)}] = [{fmt_i8(w_hh_q)}];\n")
        f.write(f"pub static LSTM_BIAS_I8: [i8; {len(b_lstm_q)}] = [{fmt_i8(b_lstm_q)}];\n")
        f.write(f"pub static FC_WEIGHT_I8: [i8; {len(fc_w_q)}] = [{fmt_i8(fc_w_q)}];\n")
        f.write(f"pub static FC_BIAS_I8: [i8; {len(fc_b_q)}] = [{fmt_i8(fc_b_q)}];\n\n")
        f.write("pub static NGRAM_BIGRAM_I8: [[i8; VOCAB_SIZE]; VOCAB_SIZE] = [\n")
        for row in bigram_q:
            f.write(f"    [{fmt_i8(row)}],\n")
        f.write("];\n")
    print(f"[PYTORCH] Exported quantized int8 LSTM + bigram weights -> {args.out}")


if __name__ == "__main__":
    main()
