ARG PYTHON_BASE=docker.m.daocloud.io/library/python:3.12-slim
FROM ${PYTHON_BASE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install -i https://pypi.tuna.tsinghua.edu.cn/simple -r /app/requirements.txt

COPY alembic.ini /app/alembic.ini
COPY asset_graph /app/asset_graph
COPY benchmarks /app/benchmarks

RUN mkdir -p /data/raw /data/exports /data/rules /data/imports && \
    cp /app/asset_graph/rules/signatures.yaml /data/rules/signatures.yaml
