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
const { HighAvailabilityDataStore } = require('./data-store');
const { logicalClock, CLOCK_SKEW_TOLERANCE_SECONDS } = require('./logical-clock');
const { ContextService } = require('./context-service');
const { ABACEngine } = require('./abac-engine');

const app = express();
const PORT = 3000;
const JWT_SECRET = crypto.randomBytes(32).toString('hex');
const JWT_ISSUER = 'zero-pass-gateway';
const RP_ID = 'localhost';
const RP_NAME = 'Zero-Pass Auth Gateway';
const ORIGIN = `http://localhost:${PORT}`;

const store = new HighAvailabilityDataStore();
const contextService = new ContextService();
const abac = new ABACEngine();
const challenges = new Map();

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

function base64URLToBuffer(base64url) {
  const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = base64.length % 4 === 0 ? '' : '='.repeat(4 - (base64.length % 4));
  return Buffer.from(base64 + pad, 'base64');
}

function bufferToBase64URL(buffer) {
  return Buffer.from(buffer).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function verifyTokenWithClockTolerance(token, options = {}) {
  const decoded = jwt.verify(token, JWT_SECRET, {
    issuer: JWT_ISSUER,
    ignoreExpiration: true,
    ignoreNotBefore: true,
  });

  const clockCheck = logicalClock.verifyJWTTimeClaims(decoded, {
    toleranceSec: options.toleranceSec ?? CLOCK_SKEW_TOLERANCE_SECONDS,
    requireIat: options.requireIat ?? false,
  });

  if (!clockCheck.valid) {
    const err = new Error(`Token time validation failed: ${clockCheck.errors.join('; ')}`);
    err.name = 'TokenTimeError';
    err.clockCheck = clockCheck;
    throw err;
  }

  return decoded;
}

async function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = verifyTokenWithClockTolerance(token);
    req.user = decoded;
    next();
  } catch (err) {
    if (err.name === 'TokenTimeError') {
      return res.status(401).json({ error: err.message, clock: err.clockCheck });
    }
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.post('/api/register/options', async (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'Username is required' });

  const existing = await store.getUserByUsername(username);
  if (existing) {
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
  const startTime = Date.now();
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
      const credentialIDBase64 = bufferToBase64URL(credentialID);

      await store.saveUser({
        id: crypto.randomUUID(),
        name: username,
        credentialID,
        credentialIDBase64,
        credentialPublicKey,
        counter,
      });
      challenges.delete(username);

      const nowSec = logicalClock.nowSeconds();
      const token = jwt.sign(
        { sub: username, role: 'user', auth_method: 'webauthn', iat: nowSec },
        JWT_SECRET,
        { expiresIn: '2h', issuer: JWT_ISSUER }
      );

      res.json({
        verified: true,
        token,
        perf: { totalMs: Date.now() - startTime },
        haStats: store.getStats(),
      });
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

  const user = await store.getUserByUsername(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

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

async function performWebAuthnAuthentication(username, credential, opts = {}) {
  const start = Date.now();
  let bloomUsed = false;
  let cacheUsed = false;
  let dbUsed = false;

  const credentialIdBase64 = credential.id;

  if (!store.bloom.mightContain(credentialIdBase64)) {
    bloomUsed = true;
    store.stats.bloomRejections++;
    throw new Error('Credential ID not found (bloom filter rejected)');
  }
  bloomUsed = true;
  store.stats.bloomHits++;

  let user = await store.cache.getCredential(credentialIdBase64);
  if (user) {
    cacheUsed = true;
    store.stats.cacheHits++;
  } else {
    store.stats.cacheMisses++;
    dbUsed = true;
    user = await store.db.getUserByCredentialId(credentialIdBase64);
    if (user) {
      await store.cache.setCredential(credentialIdBase64, user);
    }
  }

  if (!user) {
    throw new Error('Credential not found after bloom pass (false positive)');
  }
  if (user.name !== username) {
    throw new Error('Credential does not match username');
  }

  const expectedChallenge = challenges.get(username);
  if (!expectedChallenge) throw new Error('No pending authentication');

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

  if (!verification.verified) {
    throw new Error('WebAuthn signature verification failed');
  }

  const newCounter = verification.authenticationInfo.newCounter;
  await store.updateCounter(username, credentialIdBase64, newCounter);
  challenges.delete(username);

  const nowSec = logicalClock.nowSeconds();
  const payload = {
    sub: username,
    role: 'user',
    auth_method: 'webauthn',
    iat: nowSec,
  };
  if (opts.delegateAuth) payload.delegate_auth = true;

  const expiresIn = opts.delegateAuth ? '30m' : '2h';
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn, issuer: JWT_ISSUER });

  return {
    verified: true,
    token,
    perf: {
      totalMs: Date.now() - start,
      bloom: bloomUsed,
      cache: cacheUsed,
      db: dbUsed,
    },
    haStats: store.getStats(),
  };
}

app.post('/api/auth/verify', async (req, res) => {
  const { username, credential } = req.body;
  if (!username || !credential) return res.status(400).json({ error: 'Missing parameters' });

  try {
    const result = await performWebAuthnAuthentication(username, credential, {});
    res.json(result);
  } catch (err) {
    res.status(401).json({ error: err.message, haStats: store.getStats() });
  }
});

app.post('/api/delegate', authMiddleware, async (req, res) => {
  const { delegateTo, resource, durationHours, conditions } = req.body;
  if (!delegateTo || !resource || !durationHours) {
    return res.status(400).json({ error: 'delegateTo, resource, and durationHours are required' });
  }

  const delegateUser = await store.getUserByUsername(delegateTo);
  if (!delegateUser) {
    return res.status(404).json({ error: 'Delegate user not found' });
  }

  const delegator = req.user.sub;
  if (delegator === delegateTo) {
    return res.status(400).json({ error: 'Cannot delegate to yourself' });
  }

  let validatedConditions = null;
  if (conditions !== undefined && conditions !== null) {
    if (typeof conditions !== 'object' || Array.isArray(conditions)) {
      return res.status(400).json({ error: 'conditions must be a JSON object' });
    }
    const validation = abac.validateCondition(conditions);
    if (!validation.valid) {
      return res.status(400).json({ error: 'Invalid ABAC conditions', validationErrors: validation.errors });
    }
    validatedConditions = conditions;
  }

  const now = logicalClock.nowSeconds();
  const expiresAt = now + durationHours * 3600;

  const jwtPayload = {
    type: 'delegation',
    delegator,
    delegate: delegateTo,
    resource,
    iat: now,
    exp: expiresAt,
    iss: JWT_ISSUER,
    jti: crypto.randomUUID(),
    clock_tolerance: CLOCK_SKEW_TOLERANCE_SECONDS,
  };
  if (validatedConditions) jwtPayload.abac_conditions = validatedConditions;

  const delegationToken = jwt.sign(jwtPayload, JWT_SECRET);

  res.json({
    delegationToken,
    delegator,
    delegate: delegateTo,
    resource,
    iat: now,
    expiresAt,
    expiresAtISO: new Date(expiresAt * 1000).toISOString(),
    issuedAtISO: new Date(now * 1000).toISOString(),
    clockToleranceSec: CLOCK_SKEW_TOLERANCE_SECONDS,
    abac: {
      enabled: !!validatedConditions,
      conditions: validatedConditions || null,
      supportedAttributes: contextService.getSupportedAttributes(),
    },
  });
});

app.post('/api/auth/delegate', async (req, res) => {
  const { username, credential } = req.body;
  if (!username || !credential) return res.status(400).json({ error: 'Missing parameters' });

  try {
    const result = await performWebAuthnAuthentication(username, credential, { delegateAuth: true });
    res.json(result);
  } catch (err) {
    res.status(401).json({ error: err.message, haStats: store.getStats() });
  }
});

app.get('/api/resource/:resourceName', async (req, res) => {
  const authHeader = req.headers.authorization;
  const delegationHeader = req.headers['x-delegation-token'];

  if (!authHeader) return res.status(401).json({ error: 'No token provided' });

  const token = authHeader.split(' ')[1];
  try {
    const decoded = verifyTokenWithClockTolerance(token);
    const resourceName = req.params.resourceName;

    if (delegationHeader) {
      const delegation = verifyTokenWithClockTolerance(delegationHeader, { requireIat: true });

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

      const validity = logicalClock.isDelegationValid(delegation.exp, delegation.iat);
      if (!validity.valid) {
        return res.status(403).json({
          error: `Delegation ${validity.reason}`,
          checkedAt: new Date(logicalClock.now()).toISOString(),
          toleranceSec: CLOCK_SKEW_TOLERANCE_SECONDS,
        });
      }

      if (delegation.abac_conditions) {
        const requestCtx = await contextService.getRequestContext(req);
        const abacResult = abac.evaluate(delegation.abac_conditions, requestCtx);

        if (!abacResult.pass) {
          return res.status(403).json({
            error: 'ABAC policy denied the request — context does not satisfy delegation conditions',
            abac: {
              pass: false,
              conditions: delegation.abac_conditions,
              context: {
                geolocation: requestCtx.geolocation,
                time: requestCtx.time,
                client: { ip: requestCtx.client.ip, browser: requestCtx.device.browser, isMobile: requestCtx.device.isMobile },
                risk: requestCtx.risk,
              },
              trace: abacResult.trace,
              elapsedMicros: abacResult.elapsedMicros,
            },
          });
        }

        return res.json({
          resource: resourceName,
          data: `[DELEGATED ACCESS] Secret data of ${delegation.delegator}'s "${resourceName}" resource`,
          accessedBy: decoded.sub,
          delegatedBy: delegation.delegator,
          delegationExpiry: new Date(delegation.exp * 1000).toISOString(),
          delegationIssued: new Date(delegation.iat * 1000).toISOString(),
          accessMethod: 'delegation',
          abac: {
            pass: true,
            conditions: delegation.abac_conditions,
            context: {
              geolocation: requestCtx.geolocation,
              time: requestCtx.time,
              client: { ip: requestCtx.client.ip, browser: requestCtx.device.browser, isMobile: requestCtx.device.isMobile },
              risk: requestCtx.risk,
            },
            trace: abacResult.trace,
            elapsedMicros: abacResult.elapsedMicros,
            contextId: requestCtx.contextId,
          },
          clock: {
            checkedAt: new Date(logicalClock.now()).toISOString(),
            toleranceSec: CLOCK_SKEW_TOLERANCE_SECONDS,
          },
        });
      }

      return res.json({
        resource: resourceName,
        data: `[DELEGATED ACCESS] Secret data of ${delegation.delegator}'s "${resourceName}" resource`,
        accessedBy: decoded.sub,
        delegatedBy: delegation.delegator,
        delegationExpiry: new Date(delegation.exp * 1000).toISOString(),
        delegationIssued: new Date(delegation.iat * 1000).toISOString(),
        accessMethod: 'delegation',
        abac: { pass: false, note: 'No ABAC conditions attached — identity-only delegation' },
        clock: {
          checkedAt: new Date(logicalClock.now()).toISOString(),
          toleranceSec: CLOCK_SKEW_TOLERANCE_SECONDS,
        },
      });
    }

    return res.json({
      resource: resourceName,
      data: `Secret data of your "${resourceName}" resource`,
      accessedBy: decoded.sub,
      accessMethod: 'direct',
      clock: {
        checkedAt: new Date(logicalClock.now()).toISOString(),
        toleranceSec: CLOCK_SKEW_TOLERANCE_SECONDS,
      },
    });
  } catch (err) {
    if (err.name === 'TokenTimeError') {
      return res.status(401).json({ error: err.message, clock: err.clockCheck });
    }
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
});

app.get('/api/me', authMiddleware, (req, res) => {
  res.json({
    username: req.user.sub,
    role: req.user.role,
    authMethod: req.user.auth_method,
    iat: req.user.iat ? new Date(req.user.iat * 1000).toISOString() : null,
    clockNow: new Date(logicalClock.now()).toISOString(),
  });
});

app.get('/api/users', (req, res) => {
  res.json({ users: store.getAllUsernames() });
});

app.get('/api/ha/status', (req, res) => {
  res.json({
    clock: {
      now: new Date(logicalClock.now()).toISOString(),
      toleranceSec: logicalClock.getToleranceSeconds(),
      lastSync: logicalClock.lastSync ? logicalClock.lastSync.toISOString() : null,
    },
    stats: store.getStats(),
    bloom: store.bloom.getStats(),
    abac: abac.getStats(),
    contextService: contextService.getStats(),
  });
});

app.get('/api/abac/attributes', (req, res) => {
  res.json(contextService.getSupportedAttributes());
});

app.post('/api/abac/validate', (req, res) => {
  const { conditions } = req.body;
  if (!conditions || typeof conditions !== 'object' || Array.isArray(conditions)) {
    return res.status(400).json({ error: 'conditions must be a non-null object' });
  }
  res.json(abac.validateCondition(conditions));
});

app.post('/api/abac/test', async (req, res) => {
  const { conditions } = req.body;
  if (!conditions || typeof conditions !== 'object' || Array.isArray(conditions)) {
    return res.status(400).json({ error: 'conditions must be a non-null object' });
  }
  const ctx = await contextService.getRequestContext(req);
  const result = abac.evaluate(conditions, ctx);
  res.json({ result, context: ctx });
});

async function start() {
  logicalClock.startPeriodicSync();
  await store.init();

  app.listen(PORT, () => {
    console.log(`\n🔒 Zero-Pass Auth Gateway (HA + ABAC Mode) running at http://localhost:${PORT}`);
    console.log(`   JWT Secret: ${JWT_SECRET.substring(0, 8)}...`);
    console.log(`   RP ID: ${RP_ID}`);
    console.log(`   Clock tolerance: ±${CLOCK_SKEW_TOLERANCE_SECONDS}s`);
    console.log(`   Redis: ${store.cache.client ? 'connected' : 'in-memory fallback'}`);
    console.log(`   Bloom filter: expected=${store.bloom._expectedItems}, k=${store.bloom._numHashes}`);
    console.log(`   ABAC engine: ready`);
    console.log(`   Context service: ready (${contextService.simulatedLatencyMs}ms simulated)`);
    console.log(`   Health: GET /api/ha/status`);
    console.log(`   ABAC attrs: GET /api/abac/attributes\n`);
  });
}

start().catch(err => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
