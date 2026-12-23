# IDS node for GNS3. Build it from the root of the repository:
#   docker build -t ml-ids -f gns3/Dockerfile .
FROM python:3.13-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends tcpdump \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /ids
COPY pyproject.toml README.md LICENSE ./
COPY src/ml_ids src/ml_ids
# The included model was saved with this version of scikit-learn.
RUN pip install --no-cache-dir "scikit-learn==1.10.0" .
COPY models/cicids2017_monday.joblib model.joblib
COPY gns3/start.sh /usr/local/bin/ids-start
RUN chmod +x /usr/local/bin/ids-start

# GNS3 keeps this folder on disk, inside the project.
VOLUME /captures
CMD ["ids-start"]
