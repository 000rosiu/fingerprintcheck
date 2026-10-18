const TEST_STATUS = {
    SAFE: 'safe',
    WARNING: 'warning',
    DANGER: 'danger'
};

const privacyChecks = new Map();
let currentTheme = 'dark';

document.addEventListener('DOMContentLoaded', () => {
    initializeTheme();
    setupEventListeners();
    initializeTests();
});

function byId(id) {
    return document.getElementById(id);
}

function escapeHTML(value) {
    return String(value ?? 'Unknown').replace(/[&<>"']/g, (character) => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    })[character]);
}

function safeValue(value, fallback = 'Unknown') {
    if (value === null || value === undefined || value === '') {
        return fallback;
    }

    return escapeHTML(value);
}

function setHTML(id, html) {
    const element = byId(id);
    if (element) {
        element.innerHTML = html;
    }
}

function setText(id, text) {
    const element = byId(id);
    if (element) {
        element.textContent = text;
    }
}

function renderTable(rows) {
    return `
        <div class="table-responsive">
            <table class="table table-sm align-middle">
                <tbody>
                    ${rows.map(([label, value, className = '']) => `
                        <tr>
                            <td><strong>${escapeHTML(label)}:</strong></td>
                            <td class="${escapeHTML(className)}">${value}</td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>
        </div>
    `;
}

function loadingText(text) {
    return `<span class="loading-spinner" aria-hidden="true"></span> ${escapeHTML(text)}`;
}

function setCheckStatus(name, status) {
    privacyChecks.set(name, status);
    updatePrivacyScore();
}

function initializeTheme() {
    const savedTheme = getStoredTheme();
    setTheme(savedTheme);

    const themeSwitch = byId('themeSwitch');
    if (themeSwitch) {
        themeSwitch.checked = savedTheme === 'light';
    }
}

function setTheme(theme) {
    currentTheme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-bs-theme', currentTheme);
    saveTheme(currentTheme);

    const themeIcon = byId('theme-icon');
    if (themeIcon) {
        themeIcon.className = currentTheme === 'light' ? 'fas fa-moon' : 'fas fa-sun';
    }
}

function setupEventListeners() {
    const themeSwitch = byId('themeSwitch');
    if (themeSwitch) {
        themeSwitch.addEventListener('change', () => {
            setTheme(themeSwitch.checked ? 'light' : 'dark');
        });
    }

    document.querySelectorAll('[data-test-action]').forEach((button) => {
        button.addEventListener('click', () => {
            const action = button.dataset.testAction;
            const handlers = {
                webrtc: testWebRTC,
                canvas: generateCanvasFingerprint,
                webgl: testWebGL,
                fonts: testFonts,
                ssl: testSSL,
                dns: testDNS
            };

            handlers[action]?.();
        });
    });
}

function initializeTests() {
    getIPAddress();
    loadBrowserDetails();
    loadSystemDetails();
    loadScreenDetails();
    loadPluginsDetails();
}

async function fetchJSON(url, timeout = 7000) {
    if (!window.AbortController) {
        const response = await fetch(url);
        if (!response.ok) {
            throw new Error(`Request failed with status ${response.status}`);
        }

        return await response.json();
    }

    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), timeout);

    try {
        const response = await fetch(url, { signal: controller.signal });
        if (!response.ok) {
            throw new Error(`Request failed with status ${response.status}`);
        }

        return await response.json();
    } finally {
        window.clearTimeout(timeoutId);
    }
}

function getStoredTheme() {
    try {
        return localStorage.getItem('theme') || 'dark';
    } catch (error) {
        return 'dark';
    }
}

function saveTheme(theme) {
    try {
        localStorage.setItem('theme', theme);
    } catch (error) {
        console.warn('Theme preference could not be saved:', error);
    }
}

async function getIPAddress() {
    setHTML('ip-address', loadingText('Loading...'));

    try {
        const ipData = await fetchJSON('https://api.ipify.org?format=json');
        const ip = ipData.ip;
        setText('ip-address', ip || 'Unknown IP');

        if (!ip) {
            throw new Error('IP address response did not include an IP value.');
        }

        const infoResults = await Promise.allSettled([
            getIPInfoFromIPAPI(ip),
            getIPInfoFromIPInfo(ip)
        ]);

        const hasInfo = infoResults.some((result) => result.status === 'fulfilled' && result.value);
        if (!hasInfo) {
            setHTML('ip-details', '<p class="status-warning">IP address found, but details are unavailable.</p>');
        }

        await getExtendedIPInfo(ip, infoResults.find((result) => result.value)?.value);
        setCheckStatus('ip', TEST_STATUS.WARNING);
    } catch (error) {
        console.error('IP lookup error:', error);
        setText('ip-address', 'Unable to fetch IP');
        setHTML('ip-details', '<p class="status-bad">The IP lookup service is unavailable or blocked.</p>');
        setCheckStatus('ip', TEST_STATUS.DANGER);
    }
}

async function getIPInfoFromIPAPI(ip) {
    try {
        const data = await fetchJSON(`https://ipapi.co/${encodeURIComponent(ip)}/json/`);
        if (data.error) {
            return null;
        }

        setHTML('ip-details', `
            <div class="row">
                <div class="col-md-6">
                    <p><strong>Location:</strong> ${safeValue([data.city, data.region, data.country_name].filter(Boolean).join(', '))}</p>
                    <p><strong>Coordinates:</strong> ${safeValue([data.latitude, data.longitude].filter(Boolean).join(', '))}</p>
                    <p><strong>Timezone:</strong> ${safeValue(data.timezone)}</p>
                </div>
                <div class="col-md-6">
                    <p><strong>ISP:</strong> ${safeValue(data.org)}</p>
                    <p><strong>ASN:</strong> ${safeValue(data.asn)}</p>
                    <p><strong>Postal Code:</strong> ${safeValue(data.postal)}</p>
                </div>
            </div>
        `);

        return data;
    } catch (error) {
        console.error('ipapi.co lookup error:', error);
        return null;
    }
}

async function getIPInfoFromIPInfo(ip) {
    try {
        const data = await fetchJSON(`https://ipinfo.io/${encodeURIComponent(ip)}/json`);

        if (!byId('ip-details')?.innerHTML.trim()) {
            setHTML('ip-details', `
                <div class="row">
                    <div class="col-md-6">
                        <p><strong>Location:</strong> ${safeValue([data.city, data.region, data.country].filter(Boolean).join(', '))}</p>
                        <p><strong>Coordinates:</strong> ${safeValue(data.loc)}</p>
                    </div>
                    <div class="col-md-6">
                        <p><strong>ISP:</strong> ${safeValue(data.org)}</p>
                        <p><strong>Postal:</strong> ${safeValue(data.postal)}</p>
                    </div>
                </div>
            `);
        }

        return data;
    } catch (error) {
        console.error('ipinfo.io lookup error:', error);
        return null;
    }
}

async function getExtendedIPInfo(ip, basicData = {}) {
    try {
        const [isVPN, isTor] = await Promise.all([
            checkVPNStatus(ip),
            checkTorStatus()
        ]);

        setHTML('ip-extended', `
            <div class="mt-4">
                <h6>Extended Analysis:</h6>
                <div class="row g-3">
                    <div class="col-md-3">
                        <div class="p-3 border rounded h-100">
                            <div class="leak-indicator ${isVPN ? 'leak-warning' : 'leak-info'}"></div>
                            <strong>VPN/Proxy:</strong> ${isVPN ? 'Detected' : 'Not confirmed'}
                        </div>
                    </div>
                    <div class="col-md-3">
                        <div class="p-3 border rounded h-100">
                            <div class="leak-indicator ${isTor ? 'leak-warning' : 'leak-info'}"></div>
                            <strong>Tor Exit:</strong> ${isTor ? 'Yes' : 'Not confirmed'}
                        </div>
                    </div>
                    <div class="col-md-3">
                        <div class="p-3 border rounded h-100">
                            <div class="leak-indicator leak-info"></div>
                            <strong>IP Type:</strong> ${escapeHTML(getIPType(ip))}
                        </div>
                    </div>
                    <div class="col-md-3">
                        <div class="p-3 border rounded h-100">
                            <div class="leak-indicator leak-info"></div>
                            <strong>Risk:</strong> Basic check only
                        </div>
                    </div>
                </div>
                <div class="mt-3">
                    <h6>ISP Details:</h6>
                    ${renderTable([
                        ['Organization', safeValue(basicData.org)],
                        ['ASN', safeValue(basicData.asn)],
                        ['Country Code', safeValue(basicData.country_code || basicData.country)],
                        ['Currency', safeValue(basicData.currency)],
                        ['Calling Code', safeValue(basicData.country_calling_code)]
                    ])}
                </div>
            </div>
        `);
    } catch (error) {
        console.error('Extended IP info error:', error);
    }
}

async function checkVPNStatus(ip) {
    try {
        const data = await fetchJSON(`https://vpnapi.io/api/${encodeURIComponent(ip)}?key=demo`, 5000);
        return Boolean(data.security?.vpn || data.security?.proxy || data.security?.tor);
    } catch (error) {
        return false;
    }
}

async function checkTorStatus() {
    try {
        const data = await fetchJSON('https://check.torproject.org/api/ip', 5000);
        return Boolean(data.IsTor);
    } catch (error) {
        return false;
    }
}

function getIPType(ip) {
    if (ip.includes(':')) {
        return 'IPv6';
    }

    if (ip.includes('.')) {
        return 'IPv4';
    }

    return 'Unknown';
}

function loadBrowserDetails() {
    const details = renderTable([
        ['User Agent', `<span class="small">${safeValue(navigator.userAgent)}</span>`],
        ['Browser', safeValue(getBrowserName())],
        ['Version', safeValue(getBrowserVersion())],
        ['Language', safeValue(navigator.language)],
        ['Languages', safeValue(Array.from(navigator.languages || []).join(', '))],
        ['Cookies', navigator.cookieEnabled ? 'Enabled' : 'Disabled', navigator.cookieEnabled ? 'status-warning' : 'status-good'],
        ['Do Not Track', safeValue(normalizeDoNotTrack())],
        ['Online', navigator.onLine ? 'Yes' : 'No', navigator.onLine ? 'status-good' : 'status-bad']
    ]);

    setHTML('browser-details', details);
    setCheckStatus('browser', TEST_STATUS.WARNING);
}

function loadSystemDetails() {
    const hasTouch = 'ontouchstart' in window || navigator.maxTouchPoints > 0;
    const details = renderTable([
        ['Platform', safeValue(navigator.platform)],
        ['OS', safeValue(getOSName())],
        ['CPU Cores', safeValue(navigator.hardwareConcurrency)],
        ['Memory', navigator.deviceMemory ? `${safeValue(navigator.deviceMemory)} GB` : 'Unknown'],
        ['Timezone', safeValue(Intl.DateTimeFormat().resolvedOptions().timeZone)],
        ['UTC Offset', `${new Date().getTimezoneOffset() / -60} hours`],
        ['Touch Screen', hasTouch ? 'Yes' : 'No', hasTouch ? 'status-warning' : 'status-good']
    ]);

    setHTML('system-details', details);
    setCheckStatus('system', TEST_STATUS.WARNING);
}

function loadScreenDetails() {
    const details = renderTable([
        ['Resolution', `${screen.width}x${screen.height}`],
        ['Available', `${screen.availWidth}x${screen.availHeight}`],
        ['Color Depth', `${screen.colorDepth} bit`],
        ['Pixel Ratio', safeValue(window.devicePixelRatio)],
        ['Orientation', safeValue(screen.orientation?.type)],
        ['Viewport', `${window.innerWidth}x${window.innerHeight}`]
    ]);

    setHTML('screen-details', details);
    setCheckStatus('screen', TEST_STATUS.WARNING);
}

function loadPluginsDetails() {
    const plugins = Array.from(navigator.plugins || []);

    if (plugins.length === 0) {
        setHTML('plugins-details', '<p class="status-good small">No plugins detected.</p>');
        setCheckStatus('plugins', TEST_STATUS.SAFE);
        return;
    }

    const rows = plugins.map((plugin) => [
        plugin.name || 'Unnamed plugin',
        `<span class="small">${safeValue(plugin.description)}</span>`
    ]);

    setHTML('plugins-details', renderTable(rows));
    setCheckStatus('plugins', TEST_STATUS.WARNING);
}

function testWebRTC() {
    const resultsDiv = byId('webrtc-results');
    if (!resultsDiv) {
        return;
    }

    resultsDiv.style.display = 'block';

    if (!window.RTCPeerConnection) {
        resultsDiv.innerHTML = '<p class="status-good">WebRTC is not available in this browser.</p>';
        setCheckStatus('webrtc', TEST_STATUS.SAFE);
        return;
    }

    resultsDiv.innerHTML = loadingText('Testing WebRTC...');

    const rtcConfig = {
        iceServers: [
            { urls: 'stun:stun.l.google.com:19302' },
            { urls: 'stun:stun1.l.google.com:19302' }
        ]
    };

    const pc = new RTCPeerConnection(rtcConfig);
    const ips = new Set();

    pc.onicecandidate = (event) => {
        if (!event.candidate?.candidate) {
            return;
        }

        extractCandidateIPs(event.candidate.candidate).forEach((ip) => ips.add(ip));
    };

    try {
        pc.createDataChannel('fingerprint-checkup');
        pc.createOffer()
            .then((offer) => pc.setLocalDescription(offer))
            .catch((error) => {
                console.error('WebRTC offer error:', error);
            });
    } catch (error) {
        pc.close();
        resultsDiv.innerHTML = '<p class="status-bad">Could not start the WebRTC test.</p>';
        setCheckStatus('webrtc', TEST_STATUS.DANGER);
        return;
    }

    window.setTimeout(() => {
        pc.close();
        const ipList = Array.from(ips);

        if (ipList.length === 0) {
            resultsDiv.innerHTML = '<p class="status-good">No WebRTC IP addresses were exposed.</p>';
            setCheckStatus('webrtc', TEST_STATUS.SAFE);
            return;
        }

        const hasPublicLeak = ipList.some((ip) => !isPrivateIP(ip));
        resultsDiv.innerHTML = `
            <h6>Detected IP Addresses:</h6>
            <ul>
                ${ipList.map((ip) => `
                    <li class="${isPrivateIP(ip) ? 'status-warning' : 'status-bad'}">
                        ${escapeHTML(ip)} ${isPrivateIP(ip) ? '(local)' : '(public leak)'}
                    </li>
                `).join('')}
            </ul>
            ${hasPublicLeak
                ? '<div class="alert alert-danger mt-2">Public IP leak detected via WebRTC.</div>'
                : '<div class="alert alert-warning mt-2">Only local WebRTC addresses were exposed.</div>'}
        `;
        setCheckStatus('webrtc', hasPublicLeak ? TEST_STATUS.DANGER : TEST_STATUS.WARNING);
    }, 3000);
}

async function generateCanvasFingerprint() {
    const canvas = byId('canvas-test');
    const resultsDiv = byId('canvas-results');
    if (!canvas || !resultsDiv) {
        return;
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) {
        resultsDiv.style.display = 'block';
        resultsDiv.innerHTML = '<p class="status-bad">Canvas is unavailable in this browser.</p>';
        setCheckStatus('canvas', TEST_STATUS.DANGER);
        return;
    }

    ctx.fillStyle = currentTheme === 'dark' ? '#0d1117' : '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.fillStyle = '#6457c1';
    ctx.fillRect(10, 10, 200, 50);

    ctx.fillStyle = '#ffffff';
    ctx.font = '16px JetBrains Mono, monospace';
    ctx.fillText('Fingerprint Checkup', 20, 35);

    ctx.fillStyle = '#f85149';
    ctx.beginPath();
    ctx.arc(200, 100, 30, 0, 2 * Math.PI);
    ctx.fill();

    ctx.fillStyle = '#ffffff';
    ctx.font = '12px JetBrains Mono, monospace';
    ctx.fillText('Canvas fingerprint test', 250, 100);

    const imageData = canvas.toDataURL();
    const hash = await generateHash(imageData);

    resultsDiv.style.display = 'block';
    resultsDiv.innerHTML = `
        <h6>Canvas Fingerprint:</h6>
        <p><strong>Hash:</strong> <code>${escapeHTML(hash)}</code></p>
        <p><strong>Data Length:</strong> ${imageData.length} characters</p>
        <div class="alert alert-warning mt-2">Canvas can be used for tracking.</div>
    `;
    setCheckStatus('canvas', TEST_STATUS.WARNING);
}

function testWebGL() {
    const resultsDiv = byId('webgl-results');
    if (!resultsDiv) {
        return;
    }

    resultsDiv.style.display = 'block';
    resultsDiv.innerHTML = loadingText('Testing WebGL...');

    window.setTimeout(() => {
        try {
            const canvas = document.createElement('canvas');
            const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');

            if (!gl) {
                resultsDiv.innerHTML = '<p class="status-good">WebGL is not available.</p>';
                setCheckStatus('webgl', TEST_STATUS.SAFE);
                return;
            }

            const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
            const vendor = debugInfo ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) : 'Masked or unavailable';
            const renderer = debugInfo ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) : 'Masked or unavailable';

            resultsDiv.innerHTML = `
                <h6>WebGL Information:</h6>
                ${renderTable([
                    ['Vendor', safeValue(vendor)],
                    ['Renderer', safeValue(renderer)],
                    ['Version', safeValue(gl.getParameter(gl.VERSION))],
                    ['Shading Language', safeValue(gl.getParameter(gl.SHADING_LANGUAGE_VERSION))]
                ])}
                <div class="alert alert-warning mt-2">WebGL can reveal graphics card information.</div>
            `;
            setCheckStatus('webgl', TEST_STATUS.WARNING);
        } catch (error) {
            console.error('WebGL test error:', error);
            resultsDiv.innerHTML = '<p class="status-bad">Error testing WebGL.</p>';
            setCheckStatus('webgl', TEST_STATUS.DANGER);
        }
    }, 500);
}

function testFonts() {
    const resultsDiv = byId('fonts-results');
    const progressDiv = byId('font-progress');
    const progressBar = progressDiv?.querySelector('.progress-bar');

    if (!resultsDiv || !progressDiv || !progressBar) {
        return;
    }

    resultsDiv.style.display = 'block';
    progressDiv.style.display = 'block';
    progressBar.style.width = '0%';
    resultsDiv.innerHTML = loadingText('Scanning fonts...');

    const fonts = [
        'Arial', 'Helvetica', 'Times New Roman', 'Courier New', 'Verdana', 'Georgia',
        'Palatino', 'Garamond', 'Bookman', 'Comic Sans MS', 'Trebuchet MS', 'Arial Black',
        'Impact', 'Lucida Sans Unicode', 'Tahoma', 'Lucida Console', 'Monaco',
        'Bradley Hand ITC', 'Brush Script MT', 'Luminari', 'Chalkduster', 'Papyrus',
        'Calibri', 'Cambria', 'Consolas', 'Franklin Gothic Medium', 'Segoe UI',
        'JetBrains Mono', 'Fira Code', 'Source Code Pro', 'Roboto', 'Open Sans'
    ];

    const detectedFonts = [];
    let processed = 0;

    fonts.forEach((font, index) => {
        window.setTimeout(() => {
            if (isFontAvailable(font)) {
                detectedFonts.push(font);
            }

            processed++;
            progressBar.style.width = `${(processed / fonts.length) * 100}%`;

            if (processed === fonts.length) {
                progressDiv.style.display = 'none';
                resultsDiv.innerHTML = `
                    <h6>Detected Fonts (${detectedFonts.length}/${fonts.length}):</h6>
                    <div class="small">${detectedFonts.map(escapeHTML).join(', ') || 'No tested fonts detected.'}</div>
                    <div class="alert alert-warning mt-2">Font lists can be used for identification.</div>
                `;
                setCheckStatus('fonts', TEST_STATUS.WARNING);
            }
        }, index * 30);
    });
}

function testSSL() {
    const resultsDiv = byId('ssl-results');
    if (!resultsDiv) {
        return;
    }

    const isSecureContext = location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1';

    resultsDiv.style.display = 'block';
    resultsDiv.innerHTML = `
        <h6>Connection Information:</h6>
        ${renderTable([
            ['Protocol', safeValue(location.protocol), isSecureContext ? 'status-good' : 'status-bad'],
            ['Host', safeValue(location.hostname)],
            ['Port', safeValue(location.port || (location.protocol === 'https:' ? '443' : '80'))],
            ['Secure Context', isSecureContext ? 'Yes' : 'No', isSecureContext ? 'status-good' : 'status-bad']
        ])}
        <div class="alert alert-info mt-2">Detailed certificate information is available in browser developer tools.</div>
    `;

    setCheckStatus('ssl', isSecureContext ? TEST_STATUS.SAFE : TEST_STATUS.DANGER);
}

function testDNS() {
    const resultsDiv = byId('dns-results');
    if (!resultsDiv) {
        return;
    }

    resultsDiv.style.display = 'block';
    resultsDiv.innerHTML = loadingText('Testing DNS...');

    window.setTimeout(() => {
        resultsDiv.innerHTML = `
            <h6>DNS Test:</h6>
            ${renderTable([
                ['DNS over HTTPS', 'Check browser settings', 'status-info'],
                ['DNS Leak', 'Requires an external resolver test', 'status-warning'],
                ['Resolver', 'Not exposed to client-side JavaScript']
            ])}
            <div class="alert alert-info mt-2">A browser-only page cannot reliably identify your DNS resolver.</div>
        `;
        setCheckStatus('dns', TEST_STATUS.WARNING);
    }, 800);
}

function getBrowserName() {
    const ua = navigator.userAgent;
    if (/Edg\//.test(ua)) return 'Microsoft Edge';
    if (/OPR\//.test(ua)) return 'Opera';
    if (/Firefox\//.test(ua)) return 'Firefox';
    if (/Chrome\//.test(ua) || /Chromium\//.test(ua)) return 'Chrome/Chromium';
    if (/Safari\//.test(ua)) return 'Safari';
    return 'Unknown';
}

function getBrowserVersion() {
    const ua = navigator.userAgent;
    const match = ua.match(/(?:Edg|OPR|Chrome|Chromium|Firefox|Version)\/([0-9.]+)/);
    return match ? match[1] : 'Unknown';
}

function getOSName() {
    const ua = navigator.userAgent;
    const platform = navigator.platform || '';

    if (/Android/.test(ua)) return 'Android';
    if (/iPhone|iPad|iPod/.test(ua) || (platform === 'MacIntel' && navigator.maxTouchPoints > 1)) return 'iOS/iPadOS';
    if (/Win/.test(platform)) return 'Windows';
    if (/Mac/.test(platform)) return 'macOS';
    if (/Linux/.test(platform)) return 'Linux';
    return 'Unknown';
}

function normalizeDoNotTrack() {
    const value = navigator.doNotTrack || window.doNotTrack || navigator.msDoNotTrack;

    if (value === '1' || value === 'yes') {
        return 'Enabled';
    }

    if (value === '0' || value === 'no') {
        return 'Disabled';
    }

    return 'Not set';
}

function extractCandidateIPs(candidate) {
    const ipv4Matches = candidate.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    const ipv6Matches = candidate.match(/\b(?:[a-f0-9]{1,4}:){2,}[a-f0-9]{1,4}\b/gi) || [];
    return [...ipv4Matches, ...ipv6Matches].filter((ip) => !ip.endsWith('.local'));
}

function isPrivateIP(ip) {
    if (ip.includes(':')) {
        return /^(fc|fd|fe80):/i.test(ip) || ip === '::1';
    }

    return /^(10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(ip);
}

function isFontAvailable(font) {
    const canvas = document.createElement('canvas');
    const context = canvas.getContext('2d');

    if (!context) {
        return false;
    }

    const text = 'abcdefghijklmnopqrstuvwxyz0123456789';
    context.font = '72px monospace';
    const baselineWidth = context.measureText(text).width;

    context.font = `72px "${font}", monospace`;
    const testWidth = context.measureText(text).width;

    return baselineWidth !== testWidth;
}

async function generateHash(str) {
    if (window.crypto?.subtle) {
        const data = new TextEncoder().encode(str);
        const digest = await window.crypto.subtle.digest('SHA-256', data);
        return Array.from(new Uint8Array(digest))
            .map((byte) => byte.toString(16).padStart(2, '0'))
            .join('')
            .slice(0, 32);
    }

    let hash = 0;
    for (let i = 0; i < str.length; i++) {
        hash = ((hash << 5) - hash) + str.charCodeAt(i);
        hash |= 0;
    }

    return Math.abs(hash).toString(16).padStart(8, '0');
}

function updatePrivacyScore() {
    const score = {
        safe: 0,
        warning: 0,
        danger: 0
    };

    privacyChecks.forEach((status) => {
        if (score[status] !== undefined) {
            score[status]++;
        }
    });

    setText('safe-count', score.safe);
    setText('warning-count', score.warning);
    setText('danger-count', score.danger);

    const total = score.safe + score.warning + score.danger;
    const scoreElement = byId('overall-score');
    if (!scoreElement) {
        return;
    }

    if (total === 0) {
        scoreElement.textContent = '-';
        scoreElement.className = 'status-info';
        return;
    }

    const dangerPercent = (score.danger / total) * 100;
    const warningPercent = (score.warning / total) * 100;

    if (dangerPercent > 20) {
        scoreElement.textContent = 'Low';
        scoreElement.className = 'status-bad';
    } else if (warningPercent > 50) {
        scoreElement.textContent = 'Medium';
        scoreElement.className = 'status-warning';
    } else {
        scoreElement.textContent = 'High';
        scoreElement.className = 'status-good';
    }
}

window.testWebRTC = testWebRTC;
window.generateCanvasFingerprint = generateCanvasFingerprint;
window.testWebGL = testWebGL;
window.testFonts = testFonts;
window.testSSL = testSSL;
window.testDNS = testDNS;
