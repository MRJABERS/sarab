# Sarab in a container: docker run --rm -v "$PWD:/data" sarab scan logs.jsonl
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /src
# Only the package files: lab folders (with their passwords and certificates) never get into the image.
COPY pyproject.toml requirements-lock.txt README.md LICENSE NOTICE ./
COPY sarab ./sarab
# The exact packages of requirements-lock.txt: a file with another hash stops the build.
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements-lock.txt \
    && pip install --no-cache-dir --no-deps --no-build-isolation . && rm -rf /src
RUN useradd --create-home --uid 1000 sarab
USER sarab
WORKDIR /data
ENTRYPOINT ["sarab"]
CMD ["--help"]
