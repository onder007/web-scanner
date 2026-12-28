// Builds dist/ and zips it as web-scanner-<version>.zip, the file attached to a release.
import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { fileURLToPath } from 'url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(rootDir, 'dist');
const { version } = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
const zipFile = path.join(rootDir, `web-scanner-${version}.zip`);

fs.rmSync(distDir, { recursive: true, force: true });
fs.rmSync(zipFile, { force: true });

execSync('npm run build', { cwd: rootDir, stdio: 'inherit' });

// Hidden build metadata (dist/.vite) and source maps stay out of the package.
execSync(`cd "${distDir}" && zip -r -q "${zipFile}" . -x ".*" "*/.*" "*.map"`, { stdio: 'inherit' });

const sizeKb = (fs.statSync(zipFile).size / 1024).toFixed(1);
console.log(`\nPackage: ${path.basename(zipFile)} (${sizeKb} KB)`);
