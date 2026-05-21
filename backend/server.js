const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const { OAuth2Client } = require('google-auth-library');
const { google } = require('googleapis');
const jwt = require('jsonwebtoken');
const { analyzeEmail } = require('./scamDetector');
require('dotenv').config();

const app = express();

// Base URL for OAuth redirects (auto-detect from environment)
const BASE_URL = process.env.RENDER_EXTERNAL_URL || process.env.BASE_URL || `http://localhost:${process.env.PORT || 3000}`;
const GOOGLE_REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI || `${BASE_URL}/callback`;

// Google OAuth Setup
const googleClient = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  GOOGLE_REDIRECT_URI
);
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../frontend')));

// Demo data (empty - only real Gmail emails will be shown)
const demoEmails = [];

let userEmails = [];
let sentEmails = [];
let draftEmails = [];
let trashEmails = [];

let currentUser = null;

// Routes

// Generate Google OAuth2 URL
app.get('/api/auth/google-url', (req, res) => {
  try {
    if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
      console.error('❌ Google credentials missing - using demo mode');
      // Return demo URL for testing
      return res.json({ 
        url: `${BASE_URL}/callback?code=demo_code&demo=true`,
        demo: true
      });
    }

    console.log('🔐 Generating Google OAuth URL...');
    
    const url = googleClient.generateAuthUrl({
      access_type: 'offline',
      prompt: 'consent',
      scope: [
        'https://www.googleapis.com/auth/gmail.readonly',
        'https://www.googleapis.com/auth/gmail.send',
        'https://www.googleapis.com/auth/userinfo.email',
        'https://www.googleapis.com/auth/userinfo.profile',
        'openid'
      ]
    });
    
    console.log('✅ Generated Google OAuth URL');
    res.json({ url, redirectUri: GOOGLE_REDIRECT_URI });
  } catch (error) {
    console.error('❌ Error generating Google OAuth URL:', error.message);
    res.status(500).json({ error: error.message });
  }
});

// OAuth2 Callback Handler
app.get('/callback', async (req, res) => {
  const code = req.query.code;
  const error = req.query.error;
  const isDemo = req.query.demo === 'true';
  
  if (error && !isDemo) {
    console.error('Google OAuth error:', error);
    return res.redirect(`/?error=Google%20OAuth%20failed:%20${error}`);
  }
  
  if (!code) {
    console.error('No authorization code received');
    return res.redirect('/?error=Authorization%20code%20not%20found');
  }
  
  try {
    console.log('📝 Processing OAuth callback...');
    
    let googleId, email, name, picture, accessToken, fullTokens;
    
    // Demo mode for testing
    if (isDemo || code === 'demo_code') {
      console.log('🧪 Using demo Google account...');
      googleId = 'google_demo_123456789';
      email = 'googledemo@gmail.com';
      name = 'Google Demo User';
      picture = 'https://lh3.googleusercontent.com/a/default-user';
      accessToken = 'demo_access_token_' + Date.now();
    } else {
      // Real Google OAuth flow
      console.log('✅ Got authorization code from Google');
      
      // Get token from code
      const { tokens } = await googleClient.getToken(code);
      fullTokens = tokens;
      accessToken = tokens.access_token;
      
      if (!accessToken) {
        throw new Error('No access token received from Google');
      }
      
      console.log('✅ Got access token from Google');
      console.log('🔑 Token type:', tokens.token_type);
      console.log('🔑 Scopes:', tokens.scope);
      console.log('👤 Fetching user info...');
      
      // Set credentials on the main OAuth2 client
      googleClient.setCredentials(tokens);
      
      // Fetch user info using https module (built-in, no extra dependencies)
      let profile;
      
      try {
        profile = await new Promise((resolve, reject) => {
          const https = require('https');
          const options = {
            hostname: 'www.googleapis.com',
            path: '/oauth2/v2/userinfo',
            method: 'GET',
            headers: { 'Authorization': `Bearer ${accessToken}` }
          };
          
          const request = https.request(options, (response) => {
            let data = '';
            response.on('data', (chunk) => { data += chunk; });
            response.on('end', () => {
              if (response.statusCode === 200) {
                resolve(JSON.parse(data));
              } else {
                reject(new Error(`Userinfo API returned ${response.statusCode}: ${data}`));
              }
            });
          });
          
          request.on('error', reject);
          request.end();
        });
        
        console.log('✅ Got user profile:', profile.email);
      } catch (httpsErr) {
        console.log('⚠️ HTTPS fetch failed:', httpsErr.message);
        console.log('Trying googleapis client as fallback...');
        // Fallback to googleapis client
        const oauth2 = google.oauth2({
          auth: googleClient,
          version: 'v2'
        });
        const userinfo = await oauth2.userinfo.get();
        profile = userinfo.data;
      }
      
      googleId = profile.id;
      email = profile.email;
      name = profile.name;
      picture = profile.picture;
      
      if (!email || !googleId) {
        throw new Error('Missing required user info from Google');
      }
    }
    
    console.log(`✅ Authenticated user: ${email}`);
    
    // Create user session
    currentUser = {
      id: googleId,
      email: email,
      name: name || email,
      picture: picture || '',
      provider: 'google',
      accessToken: accessToken
    };
    
    // Fetch Gmail emails
    userEmails = [];
    sentEmails = [];
    draftEmails = [];
    trashEmails = [];
    
    // Only try to fetch Gmail if not in demo mode
    if (!isDemo && code !== 'demo_code') {
      await fetchGmailEmails(fullTokens || accessToken, email);
    }
    
    // Generate JWT token
    const jwtToken = jwt.sign(
      { id: currentUser.id, email: currentUser.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    
    const totalEmails = userEmails.length + sentEmails.length + draftEmails.length + trashEmails.length;
    console.log(`📧 Loaded ${totalEmails} total emails (${userEmails.length} inbox, ${sentEmails.length} sent, ${draftEmails.length} drafts, ${trashEmails.length} trash)`);
    
    // Redirect back to frontend with token
    const params = new URLSearchParams({
      token: jwtToken,
      user: JSON.stringify(currentUser),
      emailCount: totalEmails
    });
    
    res.redirect(`/?${params}`);
  } catch (error) {
    console.error('OAuth Callback Error:', error);
    res.status(500).send('Authentication failed: ' + error.message);
  }
});

// Firebase Google Auth Handler
app.post('/api/auth/firebase-google', async (req, res) => {
  try {
    const { accessToken, user } = req.body;
    
    if (!accessToken || !user) {
      return res.status(400).json({ success: false, error: 'Missing access token or user data' });
    }
    
    console.log('Firebase Google Auth - User:', user.email);
    
    // Set current user
    currentUser = {
      id: user.id,
      email: user.email,
      name: user.name,
      picture: user.picture,
      provider: 'google',
      accessToken: accessToken
    };
    
    // Clear and fetch Gmail emails
    userEmails = [];
    sentEmails = [];
    draftEmails = [];
    trashEmails = [];
    
    await fetchGmailEmails(accessToken, user.email);
    
    // Generate JWT token
    const jwtToken = jwt.sign(
      { id: currentUser.id, email: currentUser.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    
    res.json({
      success: true,
      token: jwtToken,
      user: currentUser,
      emailCount: userEmails.length
    });
    
  } catch (error) {
    console.error('Firebase Auth Error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// Logout
app.post('/api/logout', (req, res) => {
  currentUser = null;
  res.json({ success: true });
});

// Google OAuth Login
app.post('/api/auth/google', async (req, res) => {
  try {
    const { tokenId, accessToken } = req.body;

    if (!tokenId) {
      return res.status(400).json({ error: 'Token ID is required' });
    }

    // Verify the ID token with Google
    const ticket = await googleClient.verifyIdToken({
      idToken: tokenId,
      audience: process.env.GOOGLE_CLIENT_ID
    });

    const payload = ticket.getPayload();
    const googleId = payload['sub'];
    const email = payload['email'];
    const name = payload['name'];
    const picture = payload['picture'];

    // Create user
    currentUser = {
      id: googleId,
      email: email,
      name: name,
      picture: picture,
      provider: 'google',
      accessToken: accessToken  // Store the access token for Gmail API
    };

    // Reset email folders
    userEmails = [];
    sentEmails = [];
    draftEmails = [];
    trashEmails = [];

    // Fetch Gmail emails if access token is available
    if (accessToken) {
      await fetchGmailEmails(accessToken, email);
    }

    // Generate JWT token
    const jwtToken = jwt.sign(
      { id: currentUser.id, email: currentUser.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      user: currentUser,
      jwtToken: jwtToken,
      emailCount: userEmails.length
    });
  } catch (error) {
    console.error('Google Auth Error:', error.message);
    res.status(401).json({ error: 'Invalid token or authentication failed' });
  }
});

// Helper: recursively extract email body from payload parts
function extractBody(payload) {
  let textBody = '';
  let htmlBody = '';

  if (payload.parts && payload.parts.length > 0) {
    for (const part of payload.parts) {
      if (part.mimeType === 'multipart/alternative' || part.mimeType === 'multipart/mixed' || part.mimeType === 'multipart/related') {
        // Recurse into nested multipart
        const nested = extractBody(part);
        if (nested.text) textBody = nested.text;
        if (nested.html) htmlBody = nested.html;
      } else if (part.mimeType === 'text/plain' && part.body && part.body.data) {
        textBody = Buffer.from(part.body.data, 'base64').toString('utf8');
      } else if (part.mimeType === 'text/html' && part.body && part.body.data) {
        htmlBody = Buffer.from(part.body.data, 'base64').toString('utf8');
      }
    }
  } else if (payload.body && payload.body.data) {
    const decoded = Buffer.from(payload.body.data, 'base64').toString('utf8');
    if (payload.mimeType === 'text/html') {
      htmlBody = decoded;
    } else {
      textBody = decoded;
    }
  }

  return { text: textBody, html: htmlBody };
}

// Helper: strip HTML tags for preview text
function stripHtml(html) {
  return html
    .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, '')
    .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, ' ')
    .trim();
}

// Helper: fetch a list of Gmail messages and parse them
async function fetchGmailMessageList(gmail, query, maxResults, userEmail) {
  const results = [];
  let nextPageToken = null;
  let fetched = 0;

  try {
    do {
      const listParams = {
        userId: 'me',
        q: query,
        maxResults: Math.min(maxResults - fetched, 100) // Gmail API max per page is 100
      };
      if (nextPageToken) listParams.pageToken = nextPageToken;

      const listRes = await gmail.users.messages.list(listParams).catch(err => {
        console.log(`  Gmail list error (${query}):`, err.message);
        return null;
      });

      if (!listRes || !listRes.data.messages) break;

      const messages = listRes.data.messages;
      console.log(`  Found ${messages.length} messages for query "${query}"...`);

      // Fetch each message in parallel (batches of 10)
      for (let i = 0; i < messages.length; i += 10) {
        const batch = messages.slice(i, i + 10);
        const details = await Promise.allSettled(
          batch.map(msg =>
            gmail.users.messages.get({ userId: 'me', id: msg.id, format: 'full' })
          )
        );

        for (const result of details) {
          if (result.status !== 'fulfilled') continue;
          const message = result.value;

          try {
            const headers = message.data.payload.headers || [];
            const subject = headers.find(h => h.name.toLowerCase() === 'subject')?.value || '(No Subject)';
            const from = headers.find(h => h.name.toLowerCase() === 'from')?.value || 'Unknown Sender';
            const to = headers.find(h => h.name.toLowerCase() === 'to')?.value || userEmail;
            const dateStr = headers.find(h => h.name.toLowerCase() === 'date')?.value || new Date().toISOString();
            const labels = message.data.labelIds || [];

            // Extract body (recursive, handles nested multipart)
            const { text, html } = extractBody(message.data.payload);
            const bodyHtml = html || '';
            const bodyText = text || (html ? stripHtml(html) : '');
            const preview = bodyText.substring(0, 200);

            results.push({
              id: message.data.id,
              threadId: message.data.threadId,
              from: from,
              to: to,
              subject: subject,
              body: bodyText || '(No content)',
              bodyHtml: bodyHtml,
              preview: preview,
              date: new Date(dateStr),
              read: !labels.includes('UNREAD'),
              unread: labels.includes('UNREAD'),
              starred: labels.includes('STARRED'),
              labels: labels,
              snippet: message.data.snippet || ''
            });
          } catch (parseErr) {
            console.log('  Error parsing message:', parseErr.message);
          }
        }
      }

      fetched += messages.length;
      nextPageToken = listRes.data.nextPageToken;
    } while (nextPageToken && fetched < maxResults);

  } catch (err) {
    console.log(`  Error fetching messages for "${query}":`, err.message);
  }

  return results;
}

// Main function to fetch all Gmail emails across folders
async function fetchGmailEmails(tokensOrAccessToken, userEmail) {
  try {
    const accessToken = typeof tokensOrAccessToken === 'object' 
      ? tokensOrAccessToken.access_token 
      : tokensOrAccessToken;

    if (!accessToken) {
      console.error('❌ No access token available for Gmail API');
      return;
    }

    console.log('🔑 Access token length:', accessToken.length);

    // Use the main googleClient which already has client ID/secret
    const oauth2Client = new OAuth2Client(
      process.env.GOOGLE_CLIENT_ID,
      process.env.GOOGLE_CLIENT_SECRET,
      `${BASE_URL}/callback`
    );
    
    // Set the full tokens if available, otherwise just access_token
    if (typeof tokensOrAccessToken === 'object') {
      oauth2Client.setCredentials(tokensOrAccessToken);
    } else {
      oauth2Client.setCredentials({ access_token: accessToken });
    }

    // Force the access token header on every request
    oauth2Client.requestMetadata = async () => {
      return { headers: { Authorization: `Bearer ${accessToken}` } };
    };
    
    // Also set on the google options to ensure it's used
    const gmail = google.gmail({ 
      version: 'v1', 
      auth: oauth2Client,
      headers: { Authorization: `Bearer ${accessToken}` }
    });

    // Quick auth test
    try {
      const profile = await gmail.users.getProfile({ userId: 'me' });
      console.log('✅ Gmail API auth verified - email:', profile.data.emailAddress, 'messages:', profile.data.messagesTotal);
    } catch (authErr) {
      console.error('❌ Gmail API auth test failed:', authErr.message);
      // Try direct HTTP as fallback
      console.log('🔄 Trying direct HTTP fetch...');
      const https = require('https');
      const testResult = await new Promise((resolve, reject) => {
        const req = https.request({
          hostname: 'gmail.googleapis.com',
          path: '/gmail/v1/users/me/profile',
          method: 'GET',
          headers: { 'Authorization': `Bearer ${accessToken}` }
        }, (res) => {
          let data = '';
          res.on('data', chunk => data += chunk);
          res.on('end', () => {
            console.log('   Direct HTTP status:', res.statusCode);
            console.log('   Direct HTTP response:', data.substring(0, 200));
            resolve({ status: res.statusCode, data });
          });
        });
        req.on('error', reject);
        req.end();
      });
      
      if (testResult.status !== 200) {
        console.error('❌ Direct HTTP also failed - token may be invalid or Gmail API not enabled');
        throw authErr;
      }
    }

    console.log('📨 Fetching all Gmail emails...');

    // Fetch inbox, sent, drafts, and trash in parallel
    const [inboxEmails, sentResults, trashResults] = await Promise.all([
      fetchGmailMessageList(gmail, 'in:inbox', 50, userEmail),
      fetchGmailMessageList(gmail, 'in:sent', 30, userEmail),
      fetchGmailMessageList(gmail, 'in:trash', 20, userEmail)
    ]);

    // Fetch drafts separately (uses a different API)
    let draftResults = [];
    try {
      const draftsRes = await gmail.users.drafts.list({ userId: 'me', maxResults: 20 });
      if (draftsRes && draftsRes.data.drafts) {
        console.log(`  Found ${draftsRes.data.drafts.length} drafts`);
        for (const draft of draftsRes.data.drafts) {
          try {
            const draftDetail = await gmail.users.drafts.get({ userId: 'me', id: draft.id, format: 'full' });
            const msg = draftDetail.data.message;
            if (!msg || !msg.payload) continue;
            
            const headers = msg.payload.headers || [];
            const subject = headers.find(h => h.name.toLowerCase() === 'subject')?.value || '(No Subject)';
            const from = headers.find(h => h.name.toLowerCase() === 'from')?.value || userEmail;
            const to = headers.find(h => h.name.toLowerCase() === 'to')?.value || '';
            const dateStr = headers.find(h => h.name.toLowerCase() === 'date')?.value || new Date().toISOString();

            const { text, html } = extractBody(msg.payload);
            const bodyText = text || (html ? stripHtml(html) : '');

            draftResults.push({
              id: draft.id,
              threadId: msg.threadId,
              from: from,
              to: to,
              subject: subject,
              body: bodyText || '(Draft - no content)',
              bodyHtml: html || '',
              preview: bodyText.substring(0, 200),
              date: new Date(dateStr),
              read: true,
              unread: false,
              starred: false,
              labels: ['DRAFT'],
              snippet: msg.snippet || ''
            });
          } catch (draftErr) {
            console.log('  Error fetching draft:', draftErr.message);
          }
        }
      }
    } catch (draftListErr) {
      console.log('  Could not fetch drafts:', draftListErr.message);
    }

    // Assign to global arrays
    userEmails = inboxEmails;
    sentEmails = sentResults;
    draftEmails = draftResults;
    trashEmails = trashResults;

    // Sort all by date (newest first)
    userEmails.sort((a, b) => new Date(b.date) - new Date(a.date));
    sentEmails.sort((a, b) => new Date(b.date) - new Date(a.date));
    draftEmails.sort((a, b) => new Date(b.date) - new Date(a.date));
    trashEmails.sort((a, b) => new Date(b.date) - new Date(a.date));

    const totalCount = userEmails.length + sentEmails.length + draftEmails.length + trashEmails.length;
    console.log(`✅ Loaded ${totalCount} total emails:`);
    console.log(`   📥 Inbox: ${userEmails.length}`);
    console.log(`   📤 Sent: ${sentEmails.length}`);
    console.log(`   📝 Drafts: ${draftEmails.length}`);
    console.log(`   🗑️ Trash: ${trashEmails.length}`);

  } catch (gmailError) {
    console.error('Gmail API error:', gmailError.message);
    console.log('Using empty email lists as fallback');
    userEmails = [];
    sentEmails = [];
    draftEmails = [];
    trashEmails = [];
  }
}

// Get current user
app.get('/api/user', (req, res) => {
  if (currentUser) {
    res.json(currentUser);
  } else {
    res.status(401).json({ error: 'Not authenticated' });
  }
});

// Get emails by folder
app.get('/api/emails/:folder', (req, res) => {
  // Check JWT token from frontend
  const token = req.headers.authorization?.replace('Bearer ', '');
  
  if (!token && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  // Try to verify token, fall back to currentUser for OAuth session
  let user = null;
  if (token) {
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      user = decoded;
    } catch (e) {
      console.error('JWT verification failed:', e.message);
    }
  }
  
  // If no valid token, use currentUser (from OAuth session)
  if (!user && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { folder } = req.params;
  let emails = [];

  switch (folder) {
    case 'inbox':
      emails = userEmails;
      break;
    case 'sent':
      emails = sentEmails;
      break;
    case 'drafts':
      emails = draftEmails;
      break;
    case 'trash':
      emails = trashEmails;
      break;
    default:
      emails = userEmails;
  }

  res.json(emails);
});

// Get single email
app.get('/api/email/:id', (req, res) => {
  // Check JWT token from frontend
  const token = req.headers.authorization?.replace('Bearer ', '');
  
  if (!token && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  // Try to verify token, fall back to currentUser for OAuth session
  let user = null;
  if (token) {
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      user = decoded;
    } catch (e) {
      console.error('JWT verification failed:', e.message);
    }
  }
  
  // If no valid token, use currentUser (from OAuth session)
  if (!user && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { id } = req.params;

  let email = userEmails.find(e => e.id === id) ||
              sentEmails.find(e => e.id === id) ||
              draftEmails.find(e => e.id === id) ||
              trashEmails.find(e => e.id === id);

  if (email) {
    email.read = true;
    res.json(email);
  } else {
    res.status(404).json({ error: 'Email not found' });
  }
});

// Scan email for scam indicators
app.get('/api/email/:id/scan', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  let user = null;
  if (token) {
    try {
      user = jwt.verify(token, JWT_SECRET);
    } catch (e) { /* ignore */ }
  }
  if (!user && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { id } = req.params;
  const email = userEmails.find(e => e.id === id) ||
                sentEmails.find(e => e.id === id) ||
                draftEmails.find(e => e.id === id) ||
                trashEmails.find(e => e.id === id);

  if (!email) {
    return res.status(404).json({ error: 'Email not found' });
  }

  const result = analyzeEmail(email);
  res.json(result);
});

// Send email via Gmail API
app.post('/api/send', async (req, res) => {
  if (!currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { to, subject, body } = req.body;

  if (!to || !subject || !body) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  try {
    const accessToken = currentUser.accessToken;
    
    if (!accessToken) {
      return res.status(401).json({ error: 'No access token. Please sign in again.' });
    }

    // Build RFC 2822 email message
    const messageParts = [
      `From: ${currentUser.email}`,
      `To: ${to}`,
      `Subject: ${subject}`,
      `Content-Type: text/html; charset=utf-8`,
      `MIME-Version: 1.0`,
      '',
      body
    ];
    const rawMessage = messageParts.join('\r\n');
    
    // Base64url encode
    const encodedMessage = Buffer.from(rawMessage)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');

    // Send via Gmail API using direct HTTP
    const https = require('https');
    const postData = JSON.stringify({ raw: encodedMessage });
    
    const result = await new Promise((resolve, reject) => {
      const req = https.request({
        hostname: 'gmail.googleapis.com',
        path: '/gmail/v1/users/me/messages/send',
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(postData)
        }
      }, (response) => {
        let data = '';
        response.on('data', chunk => data += chunk);
        response.on('end', () => {
          resolve({ status: response.statusCode, data: JSON.parse(data) });
        });
      });
      req.on('error', reject);
      req.write(postData);
      req.end();
    });

    if (result.status === 200) {
      console.log('✅ Email sent via Gmail API to:', to);
      
      const newEmail = {
        id: result.data.id || Date.now().toString(),
        from: currentUser.email,
        to: to,
        subject: subject,
        body: body,
        date: new Date(),
        read: true,
        starred: false
      };
      sentEmails.unshift(newEmail);
      
      res.json({ success: true, message: 'Email sent successfully', email: newEmail });
    } else {
      console.error('❌ Gmail send failed:', result.status, JSON.stringify(result.data));
      res.status(500).json({ error: 'Failed to send email: ' + (result.data.error?.message || 'Unknown error') });
    }
  } catch (error) {
    console.error('Send email error:', error.message);
    res.status(500).json({ error: 'Failed to send email: ' + error.message });
  }
});

// Save draft
app.post('/api/draft', (req, res) => {
  if (!currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { to, subject, body, id } = req.body;

  if (!to && !subject && !body) {
    return res.status(400).json({ error: 'Draft is empty' });
  }

  let draft = { id: id || Date.now().toString(), to, subject, body, date: new Date(), read: false, starred: false };

  if (id) {
    const index = draftEmails.findIndex(e => e.id === id);
    if (index !== -1) {
      draftEmails[index] = draft;
    } else {
      draftEmails.push(draft);
    }
  } else {
    draftEmails.push(draft);
  }

  res.json({ success: true, draft: draft });
});

// Delete email
app.delete('/api/email/:id', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { id } = req.params;

  // Remove from inbox
  let emailIndex = userEmails.findIndex(e => e.id === id);
  if (emailIndex !== -1) {
    const email = userEmails.splice(emailIndex, 1)[0];
    trashEmails.push(email);
    return res.json({ success: true });
  }

  // Remove from sent
  emailIndex = sentEmails.findIndex(e => e.id === id);
  if (emailIndex !== -1) {
    const email = sentEmails.splice(emailIndex, 1)[0];
    trashEmails.push(email);
    return res.json({ success: true });
  }

  // Remove from drafts
  emailIndex = draftEmails.findIndex(e => e.id === id);
  if (emailIndex !== -1) {
    const email = draftEmails.splice(emailIndex, 1)[0];
    trashEmails.push(email);
    return res.json({ success: true });
  }

  res.status(404).json({ error: 'Email not found' });
});

// Permanently delete email
app.delete('/api/email/:id/permanent', (req, res) => {
  if (!currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { id } = req.params;

  let emailIndex = trashEmails.findIndex(e => e.id === id);
  if (emailIndex !== -1) {
    trashEmails.splice(emailIndex, 1);
    return res.json({ success: true });
  }

  res.status(404).json({ error: 'Email not found' });
});

// Toggle star
app.put('/api/email/:id/star', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token && !currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { id } = req.params;

  let email = userEmails.find(e => e.id === id) ||
              sentEmails.find(e => e.id === id) ||
              draftEmails.find(e => e.id === id) ||
              trashEmails.find(e => e.id === id);

  if (email) {
    email.starred = !email.starred;
    res.json({ success: true, starred: email.starred });
  } else {
    res.status(404).json({ error: 'Email not found' });
  }
});

// Search emails
app.get('/api/search', (req, res) => {
  if (!currentUser) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { q } = req.query;
  const allEmails = [...userEmails, ...sentEmails, ...draftEmails];

  const results = allEmails.filter(email =>
    email.subject.toLowerCase().includes(q.toLowerCase()) ||
    email.from.toLowerCase().includes(q.toLowerCase()) ||
    email.to.toLowerCase().includes(q.toLowerCase()) ||
    email.body.toLowerCase().includes(q.toLowerCase())
  );

  res.json(results);
});

// Serve static files
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '../frontend/index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`\n✅ SMail Server running at ${BASE_URL}`);
  console.log(`📧 Open in browser: ${BASE_URL}`);
  console.log(`� Sign in with Google to access your emails\n`);
});

