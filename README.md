# 📧 Gmail Clone

A Gmail clone application with Google OAuth integration to fetch real emails from your Gmail account.

## 📁 Project Structure

```
gmail-clone-new/
├── backend/
│   ├── server.js          # Express server with Gmail API
│   ├── package.json       # Node.js dependencies
│   └── .env               # Environment variables
├── frontend/
│   ├── index.html         # Main HTML page
│   ├── app.js             # Frontend JavaScript
│   └── styles.css         # Styling
└── README.md
```

## ✨ Features

- **Google OAuth Sign-In** - Authenticate with your Google account
- **Real Gmail Integration** - Fetch emails directly from Gmail API
- **Email Management** - View inbox, sent, drafts, trash
- **Compose Emails** - Send new emails
- **Star/Unstar** - Mark important emails
- **Search** - Search through emails
- **Responsive Design** - Works on desktop and mobile

## 🚀 Quick Start

### 1. Install Dependencies

```bash
cd backend
npm install
```

### 2. Configure Environment

Create `.env` file in `backend/` folder:

```env
GOOGLE_CLIENT_ID=your-client-id
GOOGLE_CLIENT_SECRET=your-client-secret
JWT_SECRET=your-secret-key
PORT=3000
GOOGLE_REDIRECT_URI=http://localhost:3000/callback
```

`GOOGLE_REDIRECT_URI` is optional. If omitted, the app uses `http://localhost:<PORT>/callback`.

### 3. Run the Server

```bash
cd backend
npm start
```

### 4. Open in Browser

Go to: **http://localhost:3000**

## 🔐 Google OAuth Setup

1. Go to [Google Cloud Console](https://console.cloud.google.com)
2. Create a new project
3. Enable **Gmail API**
4. Create OAuth 2.0 credentials
5. Add `http://localhost:3000/callback` as authorized redirect URI
6. Copy Client ID and Secret to `.env` file

## 📧 Usage

1. Click **"Sign in with Google"**
2. Select your Google account
3. Allow Gmail access
4. Your real emails will load!

## 🛠️ Tech Stack

- **Backend**: Node.js, Express
- **Frontend**: HTML, CSS, JavaScript
- **APIs**: Gmail API, Google OAuth 2.0
- **Auth**: JWT tokens

## 📝 License

MIT License

