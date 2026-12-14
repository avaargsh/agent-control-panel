"""Local-only vector export and byte manifests; never model attestation."""
import argparse
import hashlib
import json
from pathlib import Path

from benchmark import MAX_BYTES, exact_fields, text, unique_object
from dense import MAX_VECTOR_BYTES, normalize
from holdout import load_dataset

TOKENIZERS = {'tokenizer.json', 'tokenizer.model', 'spiece.model',
              'sentencepiece.bpe.model', 'vocab.txt', 'vocab.json'}
SUFFIXES = {'.json', '.txt', '.model', '.safetensors', '.vocab', '.merges'}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def snapshot(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('real local model directory required')
    files = {}
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix not in SUFFIXES:
            raise ValueError('unexpected model entry: ' + path.name)
        digest = hashlib.sha256()
        size = 0
        with path.open('rb') as stream:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                digest.update(chunk)
        files[path.name] = {'size': size, 'sha256': digest.hexdigest()}
    if ('config.json' not in files or not TOKENIZERS.intersection(files)
            or not any(n.endswith('.safetensors') for n in files)):
        raise ValueError('config, tokenizer and safetensors weights required')
    return {'schema': 'acp.local-model-manifest.v1', 'files': files}


def verify(root, manifest):
    if snapshot(root) != manifest:
        raise ValueError('model directory does not match frozen manifest')


def produce(raw, dataset_sha256, encoder, model_id, model_revision,
            manifest, query_prefix, passage_prefix, batch_size):
    if type(raw) is not bytes or len(raw) > MAX_BYTES or sha(raw) != dataset_sha256:
        raise ValueError('dataset bytes or digest invalid')
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    if type(data) is not dict or data.get('split') not in ('dev', 'calibration', 'holdout'):
        raise ValueError('explicit dev, calibration or holdout split required')
    _, corpus, _, tasks, _, _ = load_dataset(raw, dataset_sha256, data['split'])
    text(model_id)
    text(model_revision)
    if type(query_prefix) is not str or type(passage_prefix) is not str:
        raise ValueError('explicit string prefixes required')
    if type(batch_size) is not int or not 1 <= batch_size <= 128:
        raise ValueError('batch size must be in [1, 128]')
    exact_fields(manifest, 'schema files')
    if manifest['schema'] != 'acp.local-model-manifest.v1':
        raise ValueError('unknown manifest schema')

    dimension = None
    def encode_rows(rows, prefix):
        nonlocal dimension
        result = {}
        for offset in range(0, len(rows), batch_size):
            batch = rows[offset:offset + batch_size]
            vectors = encoder([prefix + content for _, content in batch])
            if type(vectors) is not list or len(vectors) != len(batch):
                raise ValueError('encoder row coverage mismatch')
            for (cid, _), vector in zip(batch, vectors):
                if type(vector) is not list:
                    raise ValueError('encoder must return lists of numeric values')
                if dimension is None:
                    dimension = len(vector)
                    if not 1 <= dimension <= 4096:
                        raise ValueError('invalid embedding dimension')
                result[cid] = list(normalize(vector, dimension))
        return result

    docs = encode_rows([(cid, cap.description) for cid, cap in sorted(corpus.items())],
                       passage_prefix)
    queries = encode_rows([(tid, task['query']) for tid, task in sorted(tasks.items())],
                          query_prefix)
    artifact = canonical({'schema': 'acp.discovery-vectors.v1',
                          'dataset_sha256': dataset_sha256,
                          'model_id': model_id, 'model_revision': model_revision,
                          'dimension': dimension, 'capabilities': docs, 'queries': queries})
    if len(artifact) > MAX_VECTOR_BYTES:
        raise ValueError('vector artifact exceeds size limit')
    receipt = {'evidence_kind': 'unattested_local_encoder_output',
               'dataset_sha256': dataset_sha256, 'vectors_sha256': sha(artifact),
               'model_manifest_sha256': sha(canonical(manifest)),
               'model_id': model_id, 'model_revision': model_revision,
               'query_prefix': query_prefix, 'passage_prefix': passage_prefix,
               'batch_size': batch_size, 'dimension': dimension,
               'normalization': 'l2'}
    return artifact, receipt


class LocalMeanPoolEncoder:
    """Optional CPU Transformers encoder for compatible local encoder models."""

    def __init__(self, root, max_length):
        if type(max_length) is not int or not 1 <= max_length <= 512:
            raise ValueError('max length must be in [1, 512]')
        import torch
        import transformers
        self.torch = torch
        self.version = transformers.__version__
        self.max_length = max_length
        self.tokenizer = transformers.AutoTokenizer.from_pretrained(
            str(root), local_files_only=True, trust_remote_code=False)
        self.model = transformers.AutoModel.from_pretrained(
            str(root), local_files_only=True, trust_remote_code=False,
            use_safetensors=True, torch_dtype=torch.float32).to('cpu').eval()

    def __call__(self, texts):
        inputs = self.tokenizer(texts, padding=True, truncation=True,
                                max_length=self.max_length, return_tensors='pt')
        with self.torch.inference_mode():
            hidden = self.model(**inputs).last_hidden_state
            mask = inputs['attention_mask'].unsqueeze(-1).to(hidden.dtype)
            pooled = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp_min(1)
        return pooled.tolist()


def bounded_read(path, limit):
    with path.open('rb') as stream:
        return stream.read(limit + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    freeze = sub.add_parser('snapshot')
    freeze.add_argument('--model-dir', type=Path, required=True)
    freeze.add_argument('--output', type=Path, required=True)
    encode = sub.add_parser('encode')
    for name in ('model-dir', 'manifest', 'dataset', 'output-dir'):
        encode.add_argument('--' + name, type=Path, required=True)
    for name in ('manifest-sha256', 'dataset-sha256', 'model-id', 'model-revision',
                 'query-prefix', 'passage-prefix'):
        encode.add_argument('--' + name, required=True)
    encode.add_argument('--batch-size', type=int, default=8)
    encode.add_argument('--max-length', type=int, default=512)
    args = parser.parse_args()
    if args.command == 'snapshot':
        raw = canonical(snapshot(args.model_dir))
        with args.output.open('xb') as stream:
            stream.write(raw)
        print(sha(raw))
        return
    manifest_raw = bounded_read(args.manifest, MAX_BYTES)
    if len(manifest_raw) > MAX_BYTES or sha(manifest_raw) != args.manifest_sha256:
        raise ValueError('manifest bytes or digest invalid')
    manifest = json.loads(manifest_raw.decode('utf-8'), object_pairs_hook=unique_object)
    verify(args.model_dir, manifest)
    encoder = LocalMeanPoolEncoder(args.model_dir, args.max_length)
    artifact, receipt = produce(bounded_read(args.dataset, MAX_BYTES), args.dataset_sha256,
                                encoder, args.model_id, args.model_revision, manifest,
                                args.query_prefix, args.passage_prefix, args.batch_size)
    verify(args.model_dir, manifest)
    receipt.update({'manifest_input_sha256': args.manifest_sha256,
                    'runtime': {'device': 'cpu', 'dtype': 'float32',
                                'pooling': 'attention_mask_mean',
                                'max_length': args.max_length,
                                'torch': str(encoder.torch.__version__),
                                'transformers': encoder.version}})
    args.output_dir.mkdir(exist_ok=False)
    (args.output_dir / 'vectors.json').write_bytes(artifact)
    (args.output_dir / 'receipt.json').write_bytes(canonical(receipt))
    print(json.dumps(receipt, sort_keys=True, ensure_ascii=False))


if __name__ == '__main__':
    main()
