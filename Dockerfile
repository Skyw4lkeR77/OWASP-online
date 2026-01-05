FROM python:3.11-slim

WORKDIR /app

# Install deps
RUN apt-get update && apt-get install -y wget unzip && rm -rf /var/lib/apt/lists/*

# Install Nuclei
RUN wget https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei-linux-amd64.zip \
    && unzip nuclei-linux-amd64.zip \
    && chmod +x nuclei \
    && mv nuclei /usr/local/bin/nuclei

# Install templates
RUN nuclei -update-templates

# Copy app
COPY . .

RUN pip install --no-cache-dir flask

EXPOSE 8080
CMD ["python", "app.py"]
