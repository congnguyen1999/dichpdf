import { spawn } from 'node:child_process';

const disableHmr = Boolean(process.env.DISABLE_HMR);

const apiProc = spawn(process.execPath, ['server.ts'], {
  stdio: 'inherit',
  env: {
    ...process.env,
    API_ONLY: '1',
    PORT: '3001'
  }
});

const ngArgs = [
  'serve',
  '--port=3000',
  '--host=0.0.0.0',
  '--allowed-hosts',
  '--proxy-config=proxy.conf.json'
];
if (disableHmr) {
  ngArgs.push('--live-reload=false');
}

const ngProc = spawn(
  process.platform === 'win32' ? 'npx.cmd' : 'npx',
  ['ng', ...ngArgs],
  {
    stdio: 'inherit',
    env: process.env
  }
);

let shuttingDown = false;
function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (!apiProc.killed) apiProc.kill('SIGTERM');
  if (!ngProc.killed) ngProc.kill('SIGTERM');
  process.exit(code);
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));

apiProc.on('exit', (code) => {
  if (!shuttingDown && code && code !== 0) shutdown(code);
});
ngProc.on('exit', (code) => {
  if (!shuttingDown) shutdown(code ?? 0);
});
