FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates templates
EXPOSE 6666
CMD ["gunicorn", "-b", "0.0.0.0:6666", "-w", "1", "app:app"]