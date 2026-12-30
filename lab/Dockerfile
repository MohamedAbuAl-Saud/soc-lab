FROM python:3.12-slim
WORKDIR /opt/lab
COPY lab/target.py /opt/lab/target.py
RUN mkdir -p /var/log/soc-lab
EXPOSE 8088
CMD ["python3", "/opt/lab/target.py", "--port", "8088", "--log", "/var/log/soc-lab/lab-target.jsonl"]
