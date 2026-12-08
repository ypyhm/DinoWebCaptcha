const {BlockList, isIP} = require('node:net');

const excluded = new BlockList();
for (const [base, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
    ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
    ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3]]) excluded.addSubnet(base, prefix);
const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
excluded.addSubnet('2001:db8::', 32, 'ipv6');
excluded.addSubnet('2001:2::', 48, 'ipv6');

function publicIp(ip) {
    const family = isIP(ip);
    if (family === 4 && !excluded.check(ip)) return ip;
    if (family === 6 && globalV6.check(ip, 'ipv6') && !excluded.check(ip, 'ipv6')) return ip;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
    return mapped && isIP(mapped[1]) === 4 && !excluded.check(mapped[1]) ? mapped[1] : null;
}

function retryTime(value, now, minimum) {
    if (!value) return minimum;
    if (/^\d+$/.test(value)) {
        const seconds = Number(value);
        return Number.isSafeInteger(seconds) ? Math.max(minimum, seconds) : minimum;
    }
    const date = Date.parse(value);
    return Number.isFinite(date) ? Math.max(minimum, Math.ceil(date / 1000 - now)) : minimum;
}

function createLookup(db, fetchIp = fetch) {
    const time = () => Math.floor(Date.now() / 1000);
    return async function lookup() {
        const now = time();
        const {ipnet, ipnet_rate: rate} = db.prepare('SELECT ipnet,ipnet_rate FROM runtime_policy').get();
        if (!ipnet) {
            db.exec('DELETE FROM ip_regions WHERE pending_ip IS NOT NULL');
            return;
        }
        db.prepare('DELETE FROM ip_regions WHERE expires<=?').run(now);
        // This persistent lease is shared by workers on the same database.
        const acquired = db.prepare("INSERT INTO limits VALUES('ipnet-global',?,1) ON CONFLICT(bucket) DO UPDATE SET expires=excluded.expires WHERE limits.expires<=?");
        if (!acquired.run(now + 15, now).changes) return;
        const next = db.prepare('SELECT hash,pending_ip FROM ip_regions WHERE pending_ip IS NOT NULL LIMIT 1').get();
        const finish = db.prepare('UPDATE ip_regions SET pending_ip=NULL,country=?,expires=? WHERE hash=?');
        let wait = Math.max(3, Math.ceil(60 / rate));
        try {
            if (!next) return;
            const ip = publicIp(next.pending_ip);
            if (!ip) {
                finish.run(null, now + 3600, next.hash);
                return;
            }
            const response = await fetchIp('https://ipnet.coffee/api/v1/ip/' + encodeURIComponent(ip),
                {redirect: 'error', signal: AbortSignal.timeout(3500)});
            if (response.status === 429 || response.status === 403) {
                wait = retryTime(response.headers.get('retry-after'), now, response.status === 403 ? 3600 : 300);
                finish.run(null, now + wait, next.hash);
                return;
            }
            if (!response.ok) throw new Error('IPNet unavailable');
            const data = await response.json();
            const country = data.location?.country_code;
            const valid = data.ip === ip && typeof country === 'string' && /^[A-Z]{2}$/.test(country);
            finish.run(valid ? country : null, now + (valid ? 21600 : 900), next.hash);
        } catch {
            wait = 120;
            if (next) finish.run(null, now + 900, next.hash);
        } finally {
            db.prepare("UPDATE limits SET expires=? WHERE bucket='ipnet-global'").run(time() + wait);
        }
    };
}

module.exports = {createLookup, publicIp};
