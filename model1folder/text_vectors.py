"""RoBERTa-base vectors for Model 1.

Each cleaned description becomes a 768-number vector: the mean of the last
hidden state, divided by its length. Word-pieces past 512 are truncated.
Padding tokens are left out of the mean. The weights stay frozen.
"""

from functools import lru_cache

import numpy as np


MODEL_NAME = "roberta-base"


@lru_cache(maxsize=1)
def _encoder():
    import torch
    from transformers import AutoModel, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModel.from_pretrained(MODEL_NAME)
    model.eval()
    device = "cpu"
    if torch.backends.mps.is_available():
        device = "mps"
    model.to(device)
    return tokenizer, model, device


def embed_texts(texts, batch_size=32, max_words=None):
    import torch

    tokenizer, model, device = _encoder()
    prepared = []
    for text in texts:
        words = str(text).split()
        if max_words:
            words = words[:max_words]
        prepared.append(" ".join(words))
    import time

    order = np.argsort([len(text) for text in prepared])
    out = np.zeros((len(prepared), 768), dtype=np.float32)
    started = time.time()
    for start in range(0, len(order), batch_size):
        idx = order[start:start + batch_size]
        batch = [prepared[i] for i in idx]
        encoded = tokenizer(batch, padding=True, truncation=True, max_length=512, return_tensors="pt")
        encoded = {key: value.to(device) for key, value in encoded.items()}
        with torch.no_grad():
            hidden = model(**encoded).last_hidden_state
        mask = encoded["attention_mask"].unsqueeze(-1).to(hidden.dtype)
        pooled = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1)
        pooled = pooled / pooled.norm(dim=1, keepdim=True).clamp(min=1e-9)
        out[idx] = pooled.detach().cpu().numpy().astype(np.float32)
        done = min(start + batch_size, len(order))
        if len(order) > 1 and (done == len(order) or done % 1024 < batch_size):
            print(f"  {done:,}/{len(order):,} descriptions, {time.time() - started:.0f}s", flush=True)
    return out
