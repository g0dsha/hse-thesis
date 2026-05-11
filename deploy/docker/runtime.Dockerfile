FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.runtime.txt /app/requirements.runtime.txt

RUN pip install --upgrade pip \
    && pip install --extra-index-url https://download.pytorch.org/whl/cpu -r /app/requirements.runtime.txt

COPY src /app/prototype/src
COPY configs /app/prototype/configs
COPY scripts/runtime_config.py /app/prototype/scripts/runtime_config.py
COPY artifacts/calibration /app/prototype/artifacts/calibration
COPY artifacts/models/local /app/prototype/artifacts/models/local
COPY src/proposed_bpf/macro_agent/model_params.json /app/prototype/src/proposed_bpf/macro_agent/model_params.json

RUN mkdir -p /app/prototype/artifacts/raw/graphs /app/prototype/artifacts/reports /app/prototype/artifacts/logs

CMD ["python", "-m", "prototype.src.proposed_bpf.local_model_service.app"]
