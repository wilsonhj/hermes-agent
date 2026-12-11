import type { Session } from 'electron'

import { applyPreviewGuestAttachPrefs } from './preview-guest-throttle'

export interface WebviewAttachPrefs {
  preload?: string
  preloadURL?: string
  backgroundThrottling?: boolean
  nodeIntegration?: boolean
  nodeIntegrationInSubFrames?: boolean
  nodeIntegrationInWorker?: boolean
  contextIsolation?: boolean
  sandbox?: boolean
  webSecurity?: boolean
  allowRunningInsecureContent?: boolean
}

/**
 * Every `<webview>` attach in the app (main.ts `will-attach-webview`).
 *
 * A `<webview>`'s attributes are chosen by whatever wrote the tag, so a
 * renderer made to inject markup could ask for its own preload or for Node
 * (Electron's security checklist: verify webview options before creation).
 * The app's only webview, the preview pane, asks for exactly this locked-down
 * set and no preload, so forcing it changes nothing legitimate. The app's own
 * preview preload is applied afterwards, to the preview family only.
 */
export function prepareWebviewAttach(
  webPreferences: WebviewAttachPrefs,
  partition: string | undefined,
  previewPreloadPath: string,
  resolveSession?: (partition: string) => Session
): void {
  delete webPreferences.preload
  delete webPreferences.preloadURL
  Object.assign(webPreferences, {
    nodeIntegration: false,
    nodeIntegrationInSubFrames: false,
    nodeIntegrationInWorker: false,
    contextIsolation: true,
    sandbox: true,
    webSecurity: true,
    allowRunningInsecureContent: false
  })
  applyPreviewGuestAttachPrefs(webPreferences, partition, previewPreloadPath, resolveSession)
}
