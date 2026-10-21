# Text-embedding cache

The notebook turns every CVE description into 768 numbers with RoBERTa (spaCy `en_core_web_trf`). Computing them takes hours on a CPU, so they are cached here:

- `text_embeddings_roberta.npy`: one row of 768 numbers per CVE
- `text_embeddings_roberta_ids.parquet`: the CVE ID and a fingerprint of the cleaned text for each row

The cache is about 130 MB, above GitHub's 100 MB file limit, so it is not stored in git. It is attached to the repository's GitHub Release as `text_embeddings_cache.zip`.

To use it, download `text_embeddings_cache.zip` and unzip it into this folder:

```
unzip text_embeddings_cache.zip -d data/text_embeddings/
```

Without the cache, the notebook computes the embeddings itself. Install the three commented lines at the end of `requirements.txt` and use a GPU (Colab: Runtime > Change runtime type > T4 GPU). The notebook writes the new cache here, and on later runs only CVEs whose description changed are recomputed.

The cache in the release is stored at half precision to keep it small. Results computed from it can differ from the saved notebook in the third or fourth decimal place.
