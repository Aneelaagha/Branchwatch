FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin bw
COPY --from=build /install /usr/local
USER 10001
ENV PYTHONUNBUFFERED=1 PORT=8000
EXPOSE 8000
CMD ["branchwatch", "serve"]
