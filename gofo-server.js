#!/usr/bin/env node
/**
 * GOFO 对接工具 v5.3 - Node.js 代理服务器
 * 
 * 支持沙箱/生产环境切换
 * 支持独立签名计算
 * 
 * 启动: node gofo-server.js
 * 浏览器: http://localhost:8080
 */

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const url = require('url');

const PORT = 8080;
const HERE = __dirname;

// 环境配置
const ENVS = {
  sandbox: { host: 'uat-api-eu.gofoexpress.com', name: '沙箱' },
  production: { host: 'api-eu.gofoexpress.com', name: '生产' }
};

// Token 缓存: env:appId:appSecret -> { token, expire }
const TOKEN_CACHE = {};

// 读取 HTML
let HTML = '';
try { HTML = fs.readFileSync(path.join(HERE, 'gofo.html'), 'utf8'); }
catch(e) { HTML = '<h1>gofo.html not found</h1>'; }

// ===================== HTTP 请求 =====================
function httpsRequest(opts, body) {
    return new Promise((resolve, reject) => {
        const req = https.request(opts, (res) => {
            let data = '';
            res.on('data', c => data += c);
            res.on('end', () => {
                try { resolve({ status: res.statusCode, headers: res.headers, body: JSON.parse(data), raw: data }); }
                catch { resolve({ status: res.statusCode, headers: res.headers, body: data, raw: data }); }
            });
        });
        req.on('error', e => reject(new Error(e.message)));
        req.setTimeout(30000, () => { req.destroy(); reject(new Error('Timeout')); });
        if (body) req.write(body);
        req.end();
    });
}

// ===================== 请求处理器 =====================
function handler(req, res) {
    const parsed = url.parse(req.url, true);
    const method = req.method.toUpperCase();

    // CORS
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');
    if (method === 'OPTIONS') { res.writeHead(200); res.end(); return; }

    // 静态页面
    if (parsed.pathname === '/' || parsed.pathname === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html;charset=utf-8' });
        res.end(HTML);
        return;
    }

    // 收集请求 body
    let reqBody = '';
    req.on('data', c => reqBody += c);
    req.on('end', async () => {
        try {
            // === 签名计算端点 ===
            if (parsed.pathname === '/api/_sign') {
                await handleSign(req, res, reqBody);
                return;
            }
            // === Token 接口 (带缓存, 支持多环境) ===
            if (parsed.pathname === '/api/openapi/oauth2/token') {
                await handleToken(req, res, reqBody);
                return;
            }
            // === 通用代理 (支持多环境) ===
            await handleProxy(req, res, parsed, method, reqBody);
        } catch(e) {
            console.error('  ERROR:', e.message);
            writeJSON(res, 500, { error: e.message });
        }
    });
}

// ===================== 签名计算 =====================
async function handleSign(req, res, body) {
    try {
        const data = JSON.parse(body || '{}');
        const secret = data.secret || '';
        const method = (data.method || 'POST').toUpperCase();
        const uri = data.uri || '';
        const dateStr = data.date || String(Date.now());
        const bodyStr = data.body || null;

        const crypto = require('crypto');
        const m = {};
        m.date = dateStr;
        m.method = method;
        m.uri = uri;
        if (bodyStr && bodyStr.trim()) m.body = bodyStr;
        const content = Object.keys(m).sort().map(k => k+'='+m[k]).join('&');
        const sig = crypto.createHmac('sha256', secret).update(content).digest('base64');

        console.log(`[SIGN] ${method} ${uri} → ${sig.substring(0,20)}...`);
        writeJSON(res, 200, { sign: sig, content: content });
    } catch(e) {
        writeJSON(res, 500, { error: e.message });
    }
}

// ===================== Token 处理（多环境） =====================
async function handleToken(req, res, body) {
    let bodyData = {};
    try { bodyData = JSON.parse(body || '{}'); } catch(e) {}

    const appId = bodyData.appId || '';
    const appSecret = bodyData.appSecret || '';
    const envName = bodyData._env || 'sandbox';
    const env = ENVS[envName] || ENVS.sandbox;
    const cacheKey = envName + ':' + appId + ':' + appSecret;
    const now = Math.floor(Date.now() / 1000);

    console.log(`\n[TOKEN] 环境=${env.name} appId=${appId.substring(0,10)}...`);

    // 检查缓存（提前5分钟过期以安全刷新）
    if (TOKEN_CACHE[cacheKey] && now < TOKEN_CACHE[cacheKey].expire - 300) {
        const remain = Math.round((TOKEN_CACHE[cacheKey].expire - now) / 60);
        console.log(`  [TOKEN] 使用缓存（剩 ${remain} 分钟）`);
        writeJSON(res, 200, {
            accessToken: TOKEN_CACHE[cacheKey].token,
            expiresIn: Math.round(TOKEN_CACHE[cacheKey].expire - now)
        });
        return;
    }

    // 获取新 Token
    console.log(`  [TOKEN] 向 ${env.host} 请求新 Token...`);
    try {
        const result = await httpsRequest({
            hostname: env.host,
            path: '/openapi/oauth2/token',
            method: 'POST',
            headers: { 'Content-Type': 'application/json;charset=utf-8' }
        }, JSON.stringify({ grantType: 'client_credentials', appId, appSecret }));

        if (result.body && result.body.accessToken) {
            const expiresIn = result.body.expiresIn || 7200;
            TOKEN_CACHE[cacheKey] = { token: result.body.accessToken, expire: now + expiresIn };
            console.log(`  [TOKEN] ✓ 成功（有效期 ${expiresIn} 秒）`);
        } else {
            console.log(`  [TOKEN] ✗ ${result.body.message || JSON.stringify(result.body)}`);
        }

        writeJSON(res, 200, result.body);
    } catch(e) {
        console.error('  [TOKEN] ✗ 网络错误:', e.message);
        writeJSON(res, 502, { error: '获取 Token 失败: ' + e.message });
    }
}

// ===================== 通用代理（多环境） =====================
async function handleProxy(req, res, parsed, method, body) {
    let apiPath = parsed.pathname;
    if (apiPath.startsWith('/api/')) apiPath = apiPath.substring(4);

    // 从 header 获取环境
    const envName = req.headers['x-env'] || 'sandbox';
    const env = ENVS[envName] || ENVS.sandbox;

    // 清理查询参数（去掉内部参数）
    const cleanQuery = {};
    for (const k in parsed.query) {
        if (k !== '_sign_secret' && k !== '_env') cleanQuery[k] = parsed.query[k];
    }
    const qs = Object.keys(cleanQuery).map(k => k+'='+encodeURIComponent(cleanQuery[k])).join('&');
    if (qs) apiPath += '?' + qs;

    // 构建转发请求头
    const headers = { 'Content-Type': 'application/json;charset=utf-8' };
    ['token', 'sign', 'route-country'].forEach(h => {
        const v = req.headers[h];
        if (v) headers[h] = v;
    });
    // 浏览器不允许 fetch 设置 'date' header，所以用 'x-date' 代替
    if (req.headers['x-date']) headers['date'] = req.headers['x-date'];

    console.log(`\n[PROXY] [${env.name}] ${method} ${apiPath}`);
    console.log(`  token=${(headers.token||'').substring(0,16)}...`);
    console.log(`  sign=${(headers.sign||'').substring(0,20)}...`);
    if (body) console.log(`  body=${body.substring(0,120)}...`);

    try {
        const result = await httpsRequest({
            hostname: env.host,
            path: apiPath,
            method: method,
            headers: headers
        }, body || undefined);

        console.log(`  → ${result.status}`);
        writeJSON(res, result.status, result.body);
    } catch(e) {
        console.error(`  ✗ ${e.message}`);
        writeJSON(res, 502, { error: '代理错误: ' + e.message });
    }
}

// ===================== 工具函数 =====================
function writeJSON(res, status, data) {
    res.writeHead(status, { 'Content-Type': 'application/json;charset=utf-8' });
    res.end(JSON.stringify(data));
}

// ===================== 启动 =====================
const server = http.createServer(handler);
server.listen(PORT, '0.0.0.0', () => {
    console.log(`\n========================================`);
    console.log(`  GOFO 对接工具 v5.3`);
    console.log(`  http://localhost:${PORT}`);
    console.log(`========================================`);
    console.log(`  沙箱: ${ENVS.sandbox.host}`);
    console.log(`  生产: ${ENVS.production.host}`);
    console.log(`========================================\n`);
});
