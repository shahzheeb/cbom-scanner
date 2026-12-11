---
description: Automatically commit and push verified changes to git after every edit.
---

# Repository Rules

- **Push to Git After Every Change**: Whenever you complete edits to code, configuration, tests, or documentation in this repository, run the relevant verification checks (`uv run ruff check src tests`, `uv run ruff format --check src tests`, `uv run mypy src`, and `uv run pytest -v` when code or tests changed) and then stage, commit with a concise descriptive message, and push to `origin main` before concluding your response—unless the user explicitly asks to keep changes local or checks fail.
