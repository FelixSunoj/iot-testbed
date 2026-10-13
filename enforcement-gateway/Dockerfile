FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir paho-mqtt==2.1.0
COPY log_parser.py db.py policy.py enforcer.py ./
COPY attacks/ ./attacks/
CMD ["python", "enforcer.py"]
