# Pinned by digest for the same reason actions are pinned to a SHA: a tag can move.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

WORKDIR /app
COPY requirements.txt pyproject.toml README.md ./
COPY secureci ./secureci
RUN pip install --no-cache-dir -r requirements.txt . && rm -rf build

# The tool only reads files, so it does not need root.
RUN useradd --system --no-create-home secureci
USER secureci

# Mount the repository to check here.
WORKDIR /repo
ENTRYPOINT ["secureci"]
