# Sarab in a container: docker run --rm -v "$PWD:/data" sarab scan logs.jsonl
# It needs no network, no rights and no place to write except /data. The strictest way to run it:
#   docker run --rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges -v "$PWD:/data:ro" sarab scan logs.jsonl
# There is no HEALTHCHECK, because Sarab is a command that ends, not a server.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
WORKDIR /src
# Only the package files: lab folders (with their passwords and certificates) never get into the image.
COPY pyproject.toml requirements-lock.txt README.md LICENSE NOTICE ./
COPY sarab ./sarab
# The exact packages of requirements-lock.txt: a file with another hash stops the build.
RUN python -m venv --without-pip /opt/sarab \
    && export PIP_PYTHON=/opt/sarab/bin/python PIP_NO_CACHE_DIR=1 \
    && pip install --require-hashes --only-binary :all: -r requirements-lock.txt \
    && pip install --no-deps --no-build-isolation . \
    && pip uninstall --yes setuptools

# The tools for building stay behind: only Python and Sarab go on.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
COPY --from=build /opt/sarab /opt/sarab
ENV PATH=/opt/sarab/bin:$PATH PYTHONDONTWRITEBYTECODE=1
RUN pip uninstall --yes --root-user-action=ignore pip && useradd --create-home --uid 1000 sarab
USER 1000:1000
WORKDIR /data
ENTRYPOINT ["sarab"]
CMD ["--help"]
