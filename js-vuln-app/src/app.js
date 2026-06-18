// Main Express app — intentionally insecure for SAST testing
// CWE-693: Missing security headers
// CWE-614: Cookie without Secure flag
const express = require('express');
const cookieParser = require('cookie-parser');

const usersRouter = require('./routes/users');
const contentRouter = require('./routes/content');
const proxyRouter = require('./routes/proxy');

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// CWE-693: No helmet() or security headers set
// (No X-Frame-Options, no Content-Security-Policy, no X-Content-Type-Options)

// CWE-614: Session cookie set without Secure or HttpOnly flags
app.post('/api/session', (req, res) => {
  const { userId } = req.body;
  res.cookie('session', userId, {
    secure: false,   // SINK: missing Secure flag (CWE-614)
    httpOnly: false, // SINK: missing HttpOnly flag
    maxAge: 86400000
  });
  res.json({ ok: true });
});

app.use('/api/users', usersRouter);
app.use('/api/content', contentRouter);
app.use('/api/proxy', proxyRouter);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server on port ${PORT}`));

module.exports = app;
