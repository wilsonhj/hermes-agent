import { describe, expect, it } from 'vitest'

import { previewPartitionForProfile } from './preview-guest-throttle'
import { prepareWebviewAttach, type WebviewAttachPrefs } from './webview-attach'

// What a renderer that has been made to write its own `<webview>` tag can ask for.
function rendererRequested(): WebviewAttachPrefs & Record<string, unknown> {
  return {
    preload: 'file:///Users/me/Downloads/payload.js',
    nodeIntegration: true,
    nodeIntegrationInSubFrames: true,
    nodeIntegrationInWorker: true,
    contextIsolation: false,
    sandbox: false,
    webSecurity: false,
    allowRunningInsecureContent: true
  }
}

const LOCKED_DOWN = {
  nodeIntegration: false,
  nodeIntegrationInSubFrames: false,
  nodeIntegrationInWorker: false,
  contextIsolation: true,
  sandbox: true,
  webSecurity: true,
  allowRunningInsecureContent: false
}

describe('prepareWebviewAttach', () => {
  it('drops a renderer-chosen preload and Node access on a webview outside the preview family', () => {
    const prefs = rendererRequested()

    prepareWebviewAttach(prefs, 'persist:other', '/app/preview-guest-preload.js')

    expect(prefs).toEqual(LOCKED_DOWN)
  })

  it('gives a preview-family webview only the app preload, still locked down', () => {
    const prefs = rendererRequested()

    prepareWebviewAttach(prefs, previewPartitionForProfile('work'), '/app/preview-guest-preload.js')

    expect(prefs).toEqual({ ...LOCKED_DOWN, preload: '/app/preview-guest-preload.js', backgroundThrottling: true })
  })
})
