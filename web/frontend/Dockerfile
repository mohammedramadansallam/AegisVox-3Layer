# AegisVox-3L web frontend (Next.js control panel) on :3000.
# Talks to the backend at http://<host>:8000 (see lib/api.ts).
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install
COPY . .
ARG NEXT_PUBLIC_BACKEND=""
ENV NEXT_PUBLIC_BACKEND=$NEXT_PUBLIC_BACKEND
RUN npm run build

FROM node:20-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app /app
EXPOSE 3000
CMD ["npm", "start"]
