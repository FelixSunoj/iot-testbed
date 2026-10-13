FROM python:3.11-slim
WORKDIR /app
COPY log_parser.py db.py policy.py topic_model.py clustering.py profiler.py ./
CMD ["python", "profiler.py"]
