import { defineConfig, devices } from '@playwright/test'
import { mkdirSync, mkdtempSync } from 'node:fs'
import { join, resolve } from 'node:path'

const data = resolve('../data')
mkdirSync(data, {recursive: true})
const output = process.env.ADG_E2E_OUTPUT || mkdtempSync(join(data, 'browser-'))
process.env.ADG_E2E_OUTPUT = output
const python = process.env.ADG_TEST_PYTHON || (process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python')

export default defineConfig({
  testDir: 'e2e',
  timeout: 45_000,
  workers: 1,
  use: {...devices['Desktop Chrome'], baseURL: 'http://127.0.0.1:5179',
    channel: process.env.ADG_BROWSER_CHANNEL, screenshot: 'only-on-failure'},
  webServer: [
    {command: `"${python}" -m scripts.e2e_server`, cwd: '..', url: 'http://127.0.0.1:8101/api/health',
      env: {ADG_E2E_OUTPUT: output}},
    {command: 'npm run dev -- --port 5179 --strictPort', url: 'http://127.0.0.1:5179',
      env: {ADG_API_TARGET: 'http://127.0.0.1:8101'}},
  ],
})
