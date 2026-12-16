# Salesforce Sentinel AI - API + UI image (the autonomous explorer needs a visible browser: run `sentinel crawl` on the host).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    SENTINEL_DATA_DIR=/data SENTINEL_SKILLS_DIR=/app/skills \
    SENTINEL_API_HOST=0.0.0.0 SENTINEL_API_URL=http://api:8000

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY skills ./skills
COPY .streamlit ./.streamlit
RUN pip install -e ".[llm]"

RUN useradd --create-home sentinel && mkdir /data && chown sentinel /data
USER sentinel
VOLUME /data

EXPOSE 8000 8501
# default: the API; docker-compose overrides the command for the UI
CMD ["sentinel-api"]
