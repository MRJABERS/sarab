# Sarab in a container: docker run --rm -v "$PWD:/data" sarab scan logs.jsonl
FROM python:3.12-slim
WORKDIR /src
# Only the package files: lab folders (with their passwords and certificates) never get into the image.
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY sarab ./sarab
RUN pip install --no-cache-dir . && rm -rf /src
RUN useradd --create-home --uid 1000 sarab
USER sarab
WORKDIR /data
ENTRYPOINT ["sarab"]
CMD ["--help"]
