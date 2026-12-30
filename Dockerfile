# Pinned by digest for the same reason actions are pinned to a SHA: a tag can move.
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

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
