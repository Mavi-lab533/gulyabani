# Hugging Face Space (Docker) for the public Gulyabani demo: read-only pages over RECORDED cards, nothing else.
# It clones the public repository and serves gulyabani.demo_app, which has no scan route and no API docs.
FROM python:3.12-slim

ARG GULYABANI_REF=main

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user \
    PATH=/home/user/.local/bin:$PATH \
    DATABASE_PATH=/home/user/app/demo/gulyabani-demo.db
WORKDIR /home/user/app

RUN git clone --depth 1 --branch "$GULYABANI_REF" https://github.com/Mavi-lab533/gulyabani.git . \
    && pip install --no-cache-dir .

EXPOSE 7860
CMD ["uvicorn", "gulyabani.demo_app:app", "--host", "0.0.0.0", "--port", "7860"]
