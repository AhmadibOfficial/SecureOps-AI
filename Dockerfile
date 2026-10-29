FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml ./
COPY secureops ./secureops
RUN pip install --no-cache-dir .
RUN useradd -u 10001 -m appuser && mkdir -p /app/data && chown -R appuser:appuser /app/data
USER appuser
EXPOSE 8000
CMD ["uvicorn", "secureops.api:app", "--host", "0.0.0.0", "--port", "8000"]
