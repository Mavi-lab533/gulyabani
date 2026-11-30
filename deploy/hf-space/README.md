# Public demo (Hugging Face Space)

> **Not used.** When this was written, a Docker Space was the plan for the public demo. On 2026-11-30 the Hugging Face
> new-Space page showed the Docker option as paid for this account, so the demo was published as static pages on GitHub
> Pages instead (see `docs/web-ui.md`, "Public demo site"). The files in this folder are kept only as a record.

`gulyabani/demo_app.py` is the only app that is meant to be reachable from the internet. It serves the read-only
`/ui` pages over the RECORDED demo database (`demo/gulyabani-demo.db`, built by `scripts/build_demo_db.py` from
made-up fixtures). It has no scan route, no upload, no API docs and no write route. The real API
(`gulyabani.api:app`, with `POST /scan`) must never be exposed: it has no login and no rate limit and makes
outgoing requests.

## Create the Space

1. The GitHub repository must be public (the Dockerfile clones it).
2. On Hugging Face: New Space, SDK "Docker", public, name `gulyabani-demo`.
3. Put two files at the root of the Space: `Dockerfile` (from this folder) and `README.md` (the content of
   `README-space.md`, which holds the Space settings in its header).
4. Wait for the build. The Space shows the landing page; `/ui` lists the recorded cards; `/health` answers `ok`.

## Rebuild the demo database

```
uv run python scripts/build_demo_db.py demo/gulyabani-demo.db
```

The script refuses to write into an existing file, so delete the old database first.
