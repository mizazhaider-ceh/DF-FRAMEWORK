# Contributing

## Set up

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev,registry]'
pytest
```

The tests build their own synthetic data. They need no evidence and no network.

## Rules

- **Never commit evidence, case folders or personal data.** Use `mihx01 samples` for test material.
- **Evidence is only ever read.** Code that could write to an original is a bug.
- **Nothing invented.** Every finding, graph and chart must come from rows in the case database.
- **Every action is logged** in the chain of custody.
- **Times are stored in UTC.** Never guess a time zone.
- Add a test with each change. A new CLI command gets its workbench form automatically.

## Where things are

See [Under the hood](README.md#under-the-hood) and [How it is built](docs/GUIDE.md#4-how-it-is-built).
