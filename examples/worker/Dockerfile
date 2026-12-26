FROM node:24.22.1-alpine
WORKDIR /app
RUN npm install --ignore-scripts --no-audit --no-fund --no-save pg@8.23.1
COPY package.json ./
COPY src ./src
COPY examples/worker/run.cjs ./examples/worker/run.cjs
USER node
ENTRYPOINT ["node","examples/worker/run.cjs"]
