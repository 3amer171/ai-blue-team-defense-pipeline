# One image for every Python service; docker-compose decides which program each container runs.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services ./services
COPY tests ./tests
COPY ML ./ML
RUN useradd -r blue && mkdir /data && chown blue /data
USER blue
