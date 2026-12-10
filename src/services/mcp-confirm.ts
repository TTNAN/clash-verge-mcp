import { listen, type UnlistenFn } from '@tauri-apps/api/event'

import type { McpConfirmRequestView } from '@/services/cmds'

/**
 * Subscriptions for the dedicated `mcp-confirm` window. That window renders
 * no app layout, so the layout-root event bus never mounts there; these two
 * scoped listeners are its only event surface.
 */

/** Fires when the MCP server asks the native dialog to confirm an action. */
export const onMcpConfirmRequest = (
  handler: (request: McpConfirmRequestView) => void,
): Promise<UnlistenFn> =>
  listen<McpConfirmRequestView>('mcp:confirm-request', (event) =>
    handler(event.payload),
  )

/** Fires when a pending prompt must close (timeout, session/server gone). */
export const onMcpConfirmCancel = (
  handler: (id: string) => void,
): Promise<UnlistenFn> =>
  listen<string>('mcp:confirm-cancel', (event) => handler(event.payload))
