const express = require('express');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = 3000;
const JWT_SECRET = crypto.randomBytes(32).toString('hex');
const RP_ID = 'localhost';
const RP_NAME = 'Zero-Pass Auth Gateway';
const ORIGIN = `http://localhost:${PORT}`;

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const users = new Map();
const challenges = new Map();

function base64URLToBuffer(base64url) {
  const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = base64.length % 4 === 0 ? '' : '='.repeat(4 - (base64.length % 4));
  return Buffer.from(base64 + pad, 'base64');
}

function bufferToBase64URL(buffer) {
  return Buffer.from(buffer).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

app.post('/api/register/options', async (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'Username is required' });

  if (users.has(username)) {
    return res.status(409).json({ error: 'User already exists' });
  }

  const options = await generateRegistrationOptions({
    rpID: RP_ID,
    rpName: RP_NAME,
    userName: username,
    userDisplayName: username,
    attestationType: 'none',
    authenticatorSelection: {
      authenticatorAttachment: 'platform',
      userVerification: 'required',
      residentKey: 'preferred',
    },
  });

  challenges.set(username, options.challenge);

  res.json(options);
});

app.post('/api/register/verify', async (req, res) => {
  const { username, credential } = req.body;
  if (!username || !credential) return res.status(400).json({ error: 'Missing parameters' });

  const expectedChallenge = challenges.get(username);
  if (!expectedChallenge) return res.status(400).json({ error: 'No pending registration' });

  try {
    const verification = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });

    if (verification.verified) {
      const { credentialID, credentialPublicKey, counter } = verification.registrationInfo;
      users.set(username, {
        id: crypto.randomUUID(),
        name: username,
        credentialID,
        credentialPublicKey,
        counter,
      });
      challenges.delete(username);

      const token = jwt.sign(
        { sub: username, role: 'user', auth_method: 'webauthn' },
        JWT_SECRET,
        { expiresIn: '2h', issuer: 'zero-pass-gateway' }
      );

      res.json({ verified: true, token });
    } else {
      res.status(400).json({ error: 'Registration verification failed' });
    }
  } catch (err) {
    res.status(400).json({ error: `Verification error: ${err.message}` });
  }
});

app.post('/api/auth/options', async (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'Username is required' });
  if (!users.has(username)) return res.status(404).json({ error: 'User not found' });

  const user = users.get(username);
  const allowCredentials = [{
    id: user.credentialID,
    type: 'public-key',
    transports: ['internal'],
  }];

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials,
    userVerification: 'required',
  });

  challenges.set(username, options.challenge);

  res.json(options);
});

app.post('/api/auth/verify', async (req, res) => {
  const { username, credential } = req.body;
  if (!username || !credential) return res.status(400).json({ error: 'Missing parameters' });

  const user = users.get(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const expectedChallenge = challenges.get(username);
  if (!expectedChallenge) return res.status(400).json({ error: 'No pending authentication' });

  try {
    const verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: user.credentialID,
        publicKey: user.credentialPublicKey,
        counter: user.counter,
      },
    });

    if (verification.verified) {
      user.counter = verification.authenticationInfo.newCounter;
      challenges.delete(username);

      const token = jwt.sign(
        { sub: username, role: 'user', auth_method: 'webauthn' },
        JWT_SECRET,
        { expiresIn: '2h', issuer: 'zero-pass-gateway' }
      );

      res.json({ verified: true, token });
    } else {
      res.status(401).json({ error: 'Authentication failed' });
    }
  } catch (err) {
    res.status(401).json({ error: `Verification error: ${err.message}` });
  }
});

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { issuer: 'zero-pass-gateway' });
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.post('/api/delegate', authMiddleware, (req, res) => {
  const { delegateTo, resource, durationHours } = req.body;
  if (!delegateTo || !resource || !durationHours) {
    return res.status(400).json({ error: 'delegateTo, resource, and durationHours are required' });
  }

  if (!users.has(delegateTo)) {
    return res.status(404).json({ error: 'Delegate user not found' });
  }

  const delegator = req.user.sub;
  if (delegator === delegateTo) {
    return res.status(400).json({ error: 'Cannot delegate to yourself' });
  }

  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + durationHours * 3600;

  const delegationToken = jwt.sign(
    {
      type: 'delegation',
      delegator,
      delegate: delegateTo,
      resource,
      iat: now,
      exp: expiresAt,
      iss: 'zero-pass-gateway',
      jti: crypto.randomUUID(),
    },
    JWT_SECRET
  );

  res.json({
    delegationToken,
    delegator,
    delegate: delegateTo,
    resource,
    expiresAt,
    expiresAtISO: new Date(expiresAt * 1000).toISOString(),
  });
});

app.post('/api/auth/delegate', async (req, res) => {
  const { username, credential } = req.body;
  if (!username || !credential) return res.status(400).json({ error: 'Missing parameters' });

  const user = users.get(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const expectedChallenge = challenges.get(username);
  if (!expectedChallenge) return res.status(400).json({ error: 'No pending authentication' });

  try {
    const verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: user.credentialID,
        publicKey: user.credentialPublicKey,
        counter: user.counter,
      },
    });

    if (verification.verified) {
      user.counter = verification.authenticationInfo.newCounter;
      challenges.delete(username);

      const token = jwt.sign(
        { sub: username, role: 'user', auth_method: 'webauthn', delegate_auth: true },
        JWT_SECRET,
        { expiresIn: '30m', issuer: 'zero-pass-gateway' }
      );

      res.json({ verified: true, token });
    } else {
      res.status(401).json({ error: 'Delegate authentication failed' });
    }
  } catch (err) {
    res.status(401).json({ error: `Verification error: ${err.message}` });
  }
});

app.get('/api/resource/:resourceName', (req, res) => {
  const authHeader = req.headers.authorization;
  const delegationHeader = req.headers['x-delegation-token'];

  if (!authHeader) return res.status(401).json({ error: 'No token provided' });

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { issuer: 'zero-pass-gateway' });
    const resourceName = req.params.resourceName;

    if (delegationHeader) {
      const delegation = jwt.verify(delegationHeader, JWT_SECRET, { issuer: 'zero-pass-gateway' });

      if (delegation.type !== 'delegation') {
        return res.status(403).json({ error: 'Invalid delegation token type' });
      }
      if (delegation.delegate !== decoded.sub) {
        return res.status(403).json({ error: 'You are not the designated delegate' });
      }
      if (delegation.resource !== resourceName) {
        return res.status(403).json({ error: 'Delegation does not cover this resource' });
      }
      if (!decoded.delegate_auth) {
        return res.status(403).json({ error: 'Delegate must authenticate via WebAuthn secondary verification' });
      }

      return res.json({
        resource: resourceName,
        data: `[DELEGATED ACCESS] Secret data of ${delegation.delegator}'s "${resourceName}" resource`,
        accessedBy: decoded.sub,
        delegatedBy: delegation.delegator,
        delegationExpiry: new Date(delegation.exp * 1000).toISOString(),
        accessMethod: 'delegation',
      });
    }

    return res.json({
      resource: resourceName,
      data: `Secret data of your "${resourceName}" resource`,
      accessedBy: decoded.sub,
      accessMethod: 'direct',
    });
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
});

app.get('/api/me', authMiddleware, (req, res) => {
  res.json({ username: req.user.sub, role: req.user.role, authMethod: req.user.auth_method });
});

app.get('/api/users', (req, res) => {
  const userList = Array.from(users.keys());
  res.json({ users: userList });
});

app.listen(PORT, () => {
  console.log(`\n🔒 Zero-Pass Auth Gateway running at http://localhost:${PORT}`);
  console.log(`   JWT Secret: ${JWT_SECRET.substring(0, 8)}...`);
  console.log(`   RP ID: ${RP_ID}\n`);
});
