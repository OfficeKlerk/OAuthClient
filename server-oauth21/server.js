require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');

const app = express();

// Security headers для всех routes
app.use(helmet({
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    },
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            scriptSrc: ["'self'"],
            imgSrc: ["'self'", "data:", "https:"]
        }
    },
    hidePoweredBy: true
}));

app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Frame-Options', 'DENY');
    res.set('X-XSS-Protection', '1; mode=block');
    next();
});

// Validate environment variables
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    console.error('FATAL: JWT_SECRET must be at least 32 characters long');
    process.exit(1);
}

if (process.env.NODE_ENV === 'production' && !process.env.ISSUER) {
    console.error('FATAL: ISSUER must be set in production');
    process.exit(1);
}

const JWT_SECRET = process.env.JWT_SECRET;
const SALT_ROUNDS = 12;
const ISSUER = process.env.ISSUER || 'http://localhost:3000';

// Secure storage classes
class SecureLRU {
    constructor(maxSize = 10000) {
        this.maxSize = maxSize;
        this.cache = new Map();
    }
    
    set(key, value) {
        this.cache.set(key, { value, timestamp: Date.now() });
        if (this.cache.size > this.maxSize) {
            const firstKey = this.cache.keys().next().value;
            this.cache.delete(firstKey);
        }
    }
    
    has(key) {
        return this.cache.has(key);
    }
    
    get(key) {
        const item = this.cache.get(key);
        return item ? item.value : undefined;
    }
    
    delete(key) {
        return this.cache.delete(key);
    }
    
    cleanupExpired(expiryTime) {
        const now = Date.now();
        for (const [key, { timestamp }] of this.cache.entries()) {
            if (now - timestamp > expiryTime) {
                this.cache.delete(key);
            }
        }
    }
}

class SecureStorage {
    constructor(maxSize = 10000) {
        this.maxSize = maxSize;
        this.storage = new Map();
    }
    
    set(key, value) {
        if (this.storage.size >= this.maxSize) {
            const firstKey = this.storage.keys().next().value;
            this.storage.delete(firstKey);
        }
        this.storage.set(key, value);
    }
    
    get(key) { return this.storage.get(key); }
    has(key) { return this.storage.has(key); }
    delete(key) { return this.storage.delete(key); }
    get size() { return this.storage.size; }
    entries() { return this.storage.entries(); }
    values() { return this.storage.values(); }
    
    cleanupExpired(expiryField = 'expires_at') {
        const now = Date.now();
        const toDelete = [];
        
        for (const [key, value] of this.storage.entries()) {
            if (value && value[expiryField] && now > value[expiryField]) {
                toDelete.push(key);
            }
        }
        
        for (const key of toDelete) {
            this.storage.delete(key);
        }
        
        return toDelete.length;
    }
}

// Initialize secure storage with reasonable limits
const users = new SecureStorage(1000); // Reduced from 50k to 1k
const clients = new SecureStorage(100);
const authorizationCodes = new SecureStorage(5000);
const accessTokens = new SecureStorage(10000);
const refreshTokens = new SecureStorage(5000);
const revokedTokensLRU = new SecureLRU(5000);
const usedCodesLRU = new SecureLRU(5000);
const usedAccessTokens = new SecureLRU(10000);

// Rate limiting
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: { error: 'Too many requests' },
    standardHeaders: true
});

const tokenLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: { error: 'Too many token requests' },
    standardHeaders: true
});

const userInfoLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50,
    message: { error: 'Too many userinfo requests' },
    standardHeaders: true
});

// Secure CORS
const allowedOrigins = new Set([
    'http://localhost:3000',
    'https://localhost:3000',
    'demoapp://oauth-callback'
]);

app.use(cors({
    origin: function (origin, callback) {
        if (!origin || allowedOrigins.has(origin)) {
            callback(null, true);
        } else {
            callback(new Error('Not allowed by CORS'));
        }
    },
    credentials: true,
    methods: ['GET', 'POST']
}));

// HTTPS redirect in production
if (process.env.NODE_ENV === 'production') {
    app.use((req, res, next) => {
        if (req.headers['x-forwarded-proto'] !== 'https') {
            return res.redirect(`https://${req.headers.host}${req.url}`);
        }
        next();
    });
}

// Content-Type validation
app.use((req, res, next) => {
    if (req.method === 'POST' && !req.is('application/json')) {
        return res.status(415).json({ error: 'Unsupported Media Type' });
    }
    next();
});

app.use(express.json({ limit: '10kb' }));

// Security utilities
function safeCompare(a, b) {
    try {
        const strA = String(a || '');
        const strB = String(b || '');
        
        if (strA.length !== strB.length) {
            return false;
        }
        
        return crypto.timingSafeEqual(
            Buffer.from(strA, 'utf8'),
            Buffer.from(strB, 'utf8')
        );
    } catch {
        return false;
    }
}

function generateSecureRandom(length) {
    return crypto.randomBytes(length).toString('base64url');
}

function generateSecureId() {
    return generateSecureRandom(16);
}

function validateRedirectUri(uri, clientUris) {
    try {
        const url = new URL(uri);
        const isValidProtocol = ['http:', 'https:', 'demoapp:'].includes(url.protocol);
        const isAllowedUri = clientUris.includes(uri);
        return isValidProtocol && isAllowedUri;
    } catch {
        return false;
    }
}

function validateStateParameter(state) {
    if (!state) return true;
    return state.length <= 1024 && /^[a-zA-Z0-9\-._~]+$/.test(state);
}

function validateNonce(nonce) {
    if (!nonce) return true;
    return nonce.length <= 256 && /^[a-zA-Z0-9\-._~]+$/.test(nonce);
}

function validatePassword(password) {
    if (!password || password.length < 12) return false;
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasNumbers = /\d/.test(password);
    const hasSpecial = /[!@#$%^&*(),.?":{}|<>]/.test(password);
    return hasUpper && hasLower && hasNumbers && hasSpecial;
}

function verifyPKCE(codeChallenge, codeChallengeMethod, codeVerifier) {
    if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
        return false;
    }

    if (codeChallengeMethod === 'S256') {
        const calculated = crypto.createHash('sha256')
            .update(codeVerifier)
            .digest('base64url');
        return safeCompare(calculated, codeChallenge);
    }
    return false;
}

// FIXED: Proper access token validation
function validateAccessToken(token) {
    try {
        const decoded = jwt.verify(token, JWT_SECRET, { 
            algorithms: ['HS256'],
            issuer: ISSUER,
            ignoreNotBefore: false,
            ignoreExpiration: false
        });
        
        // Check main token storage first
        const tokenData = accessTokens.get(token);
        if (!tokenData || Date.now() > tokenData.expires_at) {
            return { valid: false, reason: 'token_expired_or_invalid' };
        }
        
        // Check for replay attacks (optional - for high security)
        const jtiInfo = usedAccessTokens.get(decoded.jti);
        if (jtiInfo && jtiInfo.used) {
            return { valid: false, reason: 'token_reused' };
        }
        
        return { valid: true, decoded, tokenData };
    } catch (error) {
        return { valid: false, reason: 'invalid_token' };
    }
}

// Audit logging with request ID
function logSecurityEvent(event, details, req = null) {
    const timestamp = new Date().toISOString();
    const requestId = req?.id || generateSecureRandom(8);
    const logEntry = {
        timestamp,
        requestId,
        event,
        ...details
    };
    
    if (process.env.NODE_ENV === 'production') {
        delete logEntry.client_secret;
        delete logEntry.password;
        delete logEntry.code_verifier;
    }
    
    console.log(JSON.stringify(logEntry));
}

// Add request ID middleware
app.use((req, res, next) => {
    req.id = generateSecureRandom(8);
    next();
});

class OAuth21Server {
    registerClient(clientName, redirectUris, clientType = 'public', clientSecret = null, oauthVersion = '2.1') {
        if (oauthVersion !== '2.1') {
            throw new Error('Only OAuth 2.1 clients are supported');
        }

        if (!clientName || !redirectUris || !Array.isArray(redirectUris)) {
            throw new Error('Invalid client registration data');
        }

        for (const uri of redirectUris) {
            if (!validateRedirectUri(uri, redirectUris)) {
                throw new Error(`Invalid redirect_uri: ${uri}`);
            }
        }

        const clientId = generateSecureId();
        const finalClientSecret = clientType === 'confidential' 
            ? (clientSecret || generateSecureRandom(32))
            : null;
        
        const client = {
            client_id: clientId,
            client_secret: finalClientSecret,
            client_name: clientName,
            client_type: clientType,
            grant_types: ['authorization_code', 'refresh_token'],
            response_types: ['code'],
            token_endpoint_auth_method: clientType === 'confidential' ? 'client_secret_basic' : 'none',
            redirect_uris: redirectUris,
            require_pkce: true,
            allowed_scopes: ['openid', 'profile'],
            created_at: Date.now()
        };
        
        clients.set(clientId, client);
        
        logSecurityEvent('CLIENT_REGISTERED', {
            client_id: clientId,
            client_type: clientType
        });
        
        return { 
            client_id: clientId,
            client_type: clientType,
            redirect_uris: redirectUris
        };
    }

    async registerUser(username, password) {
        if (!username || username.length < 3 || !validatePassword(password)) {
            throw new Error('Invalid username or password. Password must be at least 12 characters with uppercase, lowercase, numbers, and special characters.');
        }

        const normalizedUsername = username.toLowerCase().trim();
        if (users.has(normalizedUsername)) {
            throw new Error('User already exists');
        }

        const userId = generateSecureId();
        const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
        
        const user = {
            user_id: userId,
            username: normalizedUsername,
            password_hash: passwordHash,
            created_at: Date.now(),
            status: 'active',
            failed_attempts: 0,
            last_failed: null
        };
        
        users.set(normalizedUsername, user);
        
        logSecurityEvent('USER_REGISTERED', {
            user_id: userId,
            username: normalizedUsername
        });
        
        return { user_id: userId, status: 'registered' };
    }

    async authenticateUser(username, password) {
        const normalizedUsername = username.toLowerCase().trim();
        
        let user = users.get(normalizedUsername);
        if (!user) {
            const dummyHash = await bcrypt.hash(generateSecureRandom(32), SALT_ROUNDS);
            user = { password_hash: dummyHash, user_id: 'dummy' };
        }

        if (user !== users.get(normalizedUsername)) {
            // This is a dummy user, proceed with comparison
        } else if (user.failed_attempts >= 5) {
            const lockTime = 15 * 60 * 1000;
            if (Date.now() - (user.last_failed || 0) < lockTime) {
                throw new Error('Account temporarily locked');
            } else {
                user.failed_attempts = 0;
            }
        }

        const isValid = await bcrypt.compare(password, user.password_hash);
        
        if (user === users.get(normalizedUsername)) {
            if (!isValid) {
                user.failed_attempts = (user.failed_attempts || 0) + 1;
                user.last_failed = Date.now();
                
                logSecurityEvent('LOGIN_FAILED', {
                    username: normalizedUsername,
                    failed_attempts: user.failed_attempts
                });
                
                throw new Error('Invalid credentials');
            } else {
                user.failed_attempts = 0;
            }
        } else if (!isValid) {
            throw new Error('Invalid credentials');
        }

        if (!isValid) {
            throw new Error('Invalid credentials');
        }
        
        logSecurityEvent('LOGIN_SUCCESS', {
            user_id: user.user_id,
            username: normalizedUsername
        });
        
        return user;
    }

    async initAuthorization(username, password, clientId, redirectUri, codeChallenge, codeChallengeMethod = 'S256', scope = 'openid profile', state = null, nonce = null, req) {
        if (!validateStateParameter(state)) {
            throw new Error('Invalid state parameter');
        }

        if (!validateNonce(nonce)) {
            throw new Error('Invalid nonce parameter');
        }

        const user = await this.authenticateUser(username, password);
        const client = clients.get(clientId);
        
        if (!client) {
            throw new Error('Client not found');
        }
        
        if (!validateRedirectUri(redirectUri, client.redirect_uris)) {
            throw new Error('Invalid redirect_uri');
        }

        if (!codeChallenge) {
            throw new Error('PKCE code_challenge required');
        }

        if (codeChallengeMethod !== 'S256') {
            throw new Error('PKCE S256 method required');
        }

        const validScope = this.validateScope(scope, client);
        const authCode = generateSecureRandom(64);
        
        const codeData = {
            code: authCode,
            user_id: user.user_id,
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            code_challenge_method: codeChallengeMethod,
            scope: validScope,
            state: state,
            nonce: nonce || generateSecureRandom(16),
            created_at: Date.now(),
            expires_at: Date.now() + 5 * 60 * 1000
        };

        authorizationCodes.set(authCode, codeData);
        
        logSecurityEvent('AUTHORIZATION_CODE_ISSUED', {
            user_id: user.user_id,
            client_id: clientId,
            scope: validScope
        }, req);
        
        return {
            authorization_code: authCode,
            state: state,
            redirect_uri: redirectUri,
            expires_in: 300,
            scope: validScope
        };
    }

    async exchangeCodeForTokens(authCode, clientId, redirectUri, codeVerifier, clientSecret = null, req) {
        const client = clients.get(clientId);
        if (!client) {
            throw new Error('Invalid client');
        }

        if (client.client_type === 'confidential') {
            if (!clientSecret || !safeCompare(client.client_secret, clientSecret)) {
                logSecurityEvent('CLIENT_AUTH_FAILED', {
                    client_id: clientId,
                    reason: 'Invalid client_secret'
                }, req);
                throw new Error('Client authentication failed');
            }
        }

        if (usedCodesLRU.has(authCode)) {
            logSecurityEvent('AUTHORIZATION_CODE_REUSE', {
                client_id: clientId,
                code: authCode
            }, req);
            throw new Error('Invalid authorization code');
        }

        const codeData = authorizationCodes.get(authCode);
        if (!codeData) {
            throw new Error('Invalid authorization code');
        }

        if (Date.now() > codeData.expires_at) {
            authorizationCodes.delete(authCode);
            throw new Error('Authorization code expired');
        }

        if (!safeCompare(codeData.client_id, clientId)) {
            throw new Error('Invalid client');
        }

        if (!safeCompare(codeData.redirect_uri, redirectUri)) {
            throw new Error('Invalid redirect URI');
        }

        const pkceValid = verifyPKCE(codeData.code_challenge, codeData.code_challenge_method, codeVerifier);
        if (!pkceValid) {
            logSecurityEvent('PKCE_VERIFICATION_FAILED', {
                client_id: clientId,
                code: authCode
            }, req);
            throw new Error('PKCE verification failed');
        }

        const user = Array.from(users.values()).find(u => u.user_id === codeData.user_id);
        if (!user) {
            throw new Error('User not found');
        }

        const accessToken = this.generateAccessToken(user, codeData);
        const idToken = this.generateIdToken(user, codeData);
        const refreshToken = this.generateRefreshToken();

        refreshTokens.set(refreshToken, { 
            user_id: user.user_id, 
            client_id: clientId,
            scope: codeData.scope,
            created_at: Date.now(),
            expires_at: Date.now() + 30 * 24 * 60 * 60 * 1000
        });

        authorizationCodes.delete(authCode);
        usedCodesLRU.set(authCode, Date.now());

        logSecurityEvent('TOKENS_ISSUED', {
            user_id: user.user_id,
            client_id: clientId,
            scope: codeData.scope
        }, req);
        
        return {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 3600,
            refresh_token: refreshToken,
            id_token: idToken,
            scope: codeData.scope
        };
    }

    generateAccessToken(user, codeData) {
        const jti = generateSecureRandom(16);
        const payload = {
            iss: ISSUER,
            sub: user.user_id,
            aud: codeData.client_id,
            exp: Math.floor(Date.now() / 1000) + 3600,
            iat: Math.floor(Date.now() / 1000),
            scope: codeData.scope,
            auth_time: Math.floor(Date.now() / 1000),
            client_id: codeData.client_id,
            jti: jti
        };

        const token = jwt.sign(payload, JWT_SECRET, { 
            algorithm: 'HS256',
            header: { alg: 'HS256', typ: 'JWT' }
        });
        
        accessTokens.set(token, { 
            user_id: user.user_id, 
            client_id: codeData.client_id,
            scope: codeData.scope,
            expires_at: Date.now() + 3600 * 1000,
            jti: jti
        });

        // Store for optional replay protection (not marking as used initially)
        usedAccessTokens.set(jti, { 
            used: false, 
            expires_at: Date.now() + 3600 * 1000 
        });

        return token;
    }

    generateIdToken(user, codeData) {
        const payload = {
            iss: ISSUER,
            sub: user.user_id,
            aud: codeData.client_id,
            exp: Math.floor(Date.now() / 1000) + 3600,
            iat: Math.floor(Date.now() / 1000),
            auth_time: Math.floor(Date.now() / 1000),
            nonce: codeData.nonce,
            name: user.username,
            preferred_username: user.username
        };

        return jwt.sign(payload, JWT_SECRET, { 
            algorithm: 'HS256',
            header: { alg: 'HS256', typ: 'JWT' }
        });
    }

    generateRefreshToken() {
        return generateSecureRandom(64);
    }

    validateScope(scope, client) {
        if (!scope) return 'openid profile';
        
        const requestedScopes = scope.split(' ');
        const allowedScopes = client.allowed_scopes || ['openid', 'profile'];
        
        return requestedScopes.filter(s => allowedScopes.includes(s)).join(' ');
    }

    async refreshAccessToken(refreshToken, clientId, clientSecret = null, req) {
        const client = clients.get(clientId);
        if (!client) {
            throw new Error('Invalid client');
        }

        if (client.client_type === 'confidential') {
            if (!clientSecret || !safeCompare(client.client_secret, clientSecret)) {
                throw new Error('Client authentication failed');
            }
        }

        const tokenData = refreshTokens.get(refreshToken);
        if (!tokenData) {
            throw new Error('Invalid refresh token');
        }

        if (!safeCompare(tokenData.client_id, clientId)) {
            throw new Error('Client mismatch');
        }

        if (Date.now() > tokenData.expires_at) {
            refreshTokens.delete(refreshToken);
            throw new Error('Refresh token expired');
        }

        const user = Array.from(users.values()).find(u => u.user_id === tokenData.user_id);
        if (!user) {
            throw new Error('User not found');
        }

        refreshTokens.delete(refreshToken);
        revokedTokensLRU.set(refreshToken, Date.now());

        const newAccessToken = this.generateAccessToken(user, tokenData);
        const newRefreshToken = this.generateRefreshToken();
        const idToken = this.generateIdToken(user, { ...tokenData, nonce: generateSecureRandom(16) });

        refreshTokens.set(newRefreshToken, {
            ...tokenData,
            created_at: Date.now(),
            expires_at: Date.now() + 30 * 24 * 60 * 60 * 1000
        });

        logSecurityEvent('TOKENS_REFRESHED', {
            user_id: user.user_id,
            client_id: clientId
        }, req);

        return {
            access_token: newAccessToken,
            token_type: 'Bearer',
            expires_in: 3600,
            refresh_token: newRefreshToken,
            id_token: idToken,
            scope: tokenData.scope
        };
    }

    introspectToken(token) {
        if (revokedTokensLRU.has(token)) {
            return { active: false };
        }

        try {
            const decoded = jwt.verify(token, JWT_SECRET, { 
                algorithms: ['HS256'],
                issuer: ISSUER,
                ignoreNotBefore: false,
                ignoreExpiration: false
            });
            const tokenData = accessTokens.get(token);
            const isActive = tokenData && Date.now() < tokenData.expires_at;
            
            return {
                active: isActive,
                ...decoded
            };
        } catch (error) {
            return { active: false };
        }
    }

    revokeToken(token, tokenTypeHint = 'access_token', clientId, clientSecret = null, req) {
        const client = clients.get(clientId);
        if (!client) {
            throw new Error('Invalid client');
        }

        if (client.client_type === 'confidential') {
            if (!clientSecret || !safeCompare(client.client_secret, clientSecret)) {
                throw new Error('Client authentication failed');
            }
        }

        if (tokenTypeHint === 'access_token') {
            const tokenData = accessTokens.get(token);
            if (tokenData && safeCompare(tokenData.client_id, clientId)) {
                accessTokens.delete(token);
                revokedTokensLRU.set(token, Date.now());
                
                // Also mark JTI as used if we have it
                if (tokenData.jti) {
                    usedAccessTokens.set(tokenData.jti, { used: true, expires_at: Date.now() + 3600 * 1000 });
                }
            }
        } else if (tokenTypeHint === 'refresh_token') {
            const tokenData = refreshTokens.get(token);
            if (tokenData && safeCompare(tokenData.client_id, clientId)) {
                refreshTokens.delete(token);
                revokedTokensLRU.set(token, Date.now());
            }
        }

        logSecurityEvent('TOKEN_REVOKED', {
            client_id: clientId,
            token_type: tokenTypeHint
        }, req);

        return { success: true };
    }

    getUserInfo(userId) {
        const user = Array.from(users.values()).find(u => u.user_id === userId);
        if (!user) {
            throw new Error('User not found');
        }

        return {
            sub: user.user_id,
            name: user.username,
            preferred_username: user.username,
            updated_at: Math.floor(Date.now() / 1000)
        };
    }
}

// Initialize server
const oauthServer = new OAuth21Server();

// Apply rate limiting
app.use('/oauth/token', tokenLimiter);
app.use('/user/register', authLimiter);
app.use('/oauth/authorize', authLimiter);
app.use('/userinfo', userInfoLimiter);
app.use(rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: true
}));

// Routes with safe error handling
app.post('/client-registration', (req, res) => {
    try {
        const { client_name, redirect_uris, client_type } = req.body;
        const client = oauthServer.registerClient(client_name, redirect_uris, client_type);
        res.json(client);
    } catch (error) {
        const safeError = error.message.includes('Invalid') ? error.message : 'Registration failed';
        res.status(400).json({ error: safeError });
    }
});

app.post('/user/register', async (req, res) => {
    try {
        const { username, password } = req.body;
        const result = await oauthServer.registerUser(username, password);
        res.status(201).json(result);
    } catch (error) {
        const safeError = error.message.includes('Invalid') || error.message.includes('already exists') 
            ? error.message 
            : 'Registration failed';
        res.status(400).json({ error: safeError });
    }
});

app.post('/oauth/authorize', async (req, res) => {
    try {
        const { 
            username, 
            password,
            client_id, 
            redirect_uri, 
            code_challenge, 
            code_challenge_method,
            scope,
            state,
            nonce
        } = req.body;
        
        const result = await oauthServer.initAuthorization(
            username, 
            password,
            client_id, 
            redirect_uri, 
            code_challenge, 
            code_challenge_method,
            scope,
            state,
            nonce,
            req
        );
        
        res.json(result);
    } catch (error) {
        const safeError = error.message.includes('Invalid') ? error.message : 'Authorization failed';
        res.status(400).json({ error: safeError });
    }
});

app.post('/oauth/token', async (req, res) => {
    try {
        const { 
            grant_type, 
            code, 
            client_id, 
            redirect_uri, 
            code_verifier,
            refresh_token,
            client_secret
        } = req.body;
        
        let tokens;
        
        if (grant_type === 'authorization_code') {
            tokens = await oauthServer.exchangeCodeForTokens(
                code, 
                client_id, 
                redirect_uri, 
                code_verifier,
                client_secret,
                req
            );
        } else if (grant_type === 'refresh_token') {
            tokens = await oauthServer.refreshAccessToken(
                refresh_token, 
                client_id,
                client_secret,
                req
            );
        } else {
            return res.status(400).json({ error: 'Unsupported grant type' });
        }
        
        res.json(tokens);
    } catch (error) {
        const safeError = error.message.includes('Invalid') || error.message.includes('expired') 
            ? error.message 
            : 'Token exchange failed';
        res.status(400).json({ error: safeError });
    }
});

app.post('/oauth/revoke', (req, res) => {
    try {
        const { token, token_type_hint, client_id, client_secret } = req.body;
        const result = oauthServer.revokeToken(token, token_type_hint, client_id, client_secret, req);
        res.json(result);
    } catch (error) {
        res.status(400).json({ error: 'Revocation failed' });
    }
});

app.post('/oauth/introspect', (req, res) => {
    try {
        const { token } = req.body;
        const introspection = oauthServer.introspectToken(token);
        res.json(introspection);
    } catch (error) {
        res.status(400).json({ error: 'Introspection failed' });
    }
});

app.get('/userinfo', (req, res) => {
    try {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'Missing authorization header' });
        }

        const token = authHeader.substring(7);
        const validation = validateAccessToken(token);
        if (!validation.valid) {
            return res.status(401).json({ error: 'Invalid token' });
        }

        const userInfo = oauthServer.getUserInfo(validation.decoded.sub);
        res.json(userInfo);
    } catch (error) {
        res.status(401).json({ error: 'Invalid token' });
    }
});

// Secure health check
app.get('/health', (req, res) => {
    const health = {
        status: 'ok',
        timestamp: new Date().toISOString(),
        uptime: process.uptime()
    };
    
    const memoryUsage = process.memoryUsage();
    const isHealthy = memoryUsage.heapUsed / memoryUsage.heapTotal < 0.9;
    
    res.status(isHealthy ? 200 : 503).json(health);
});

// Enhanced cleanup job (5 minutes for better performance)
setInterval(() => {
    const now = Date.now();
    let cleaned = 0;
    
    cleaned += authorizationCodes.cleanupExpired();
    cleaned += accessTokens.cleanupExpired();
    cleaned += refreshTokens.cleanupExpired();
    
    usedCodesLRU.cleanupExpired(60 * 60 * 1000);
    revokedTokensLRU.cleanupExpired(24 * 60 * 60 * 1000);
    usedAccessTokens.cleanupExpired(24 * 60 * 60 * 1000);
    
    if (cleaned > 0 && process.env.NODE_ENV === 'development') {
        console.log(`Cleaned up ${cleaned} expired items`);
    }
}, 5 * 60 * 1000); // 5 minutes

// Graceful shutdown
process.on('SIGTERM', () => {
    console.log('SIGTERM received, shutting down gracefully');
    process.exit(0);
});

process.on('SIGINT', () => {
    console.log('SIGINT received, shutting down gracefully');
    process.exit(0);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    if (process.env.NODE_ENV === 'development') {
        console.log(`OAuth 2.1 Server running on port ${PORT}`);
    } else {
        console.log('OAuth 2.1 Server started');
    }
});