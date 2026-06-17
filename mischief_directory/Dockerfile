FROM node:20-slim

WORKDIR /app

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm install --production

# Copy application files
COPY app.js .
COPY views/ views/
COPY static/ static/

EXPOSE 5000

CMD ["node", "app.js"]