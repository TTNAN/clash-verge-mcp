import { BlockRounded, CheckRounded } from '@mui/icons-material'
import {
  Alert,
  Box,
  Button,
  createTheme,
  CssBaseline,
  Paper,
  ThemeProvider,
  Typography,
} from '@mui/material'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'

import {
  getPendingMcpConfirmations,
  respondMcpConfirmation,
} from '@/services/cmds'
import type { McpConfirmRequestView } from '@/services/cmds'
import { onMcpConfirmCancel, onMcpConfirmRequest } from '@/services/mcp-confirm'
import { useThemeMode } from '@/services/states'

import { defaultDarkTheme, defaultTheme } from './_theme'

/** How long the Allow button stays disabled, against reflex clicks. */
const ALLOW_DELAY_MS = 1000

/**
 * Standalone content of the dedicated `mcp-confirm` window: the native
 * confirmation dialog for MCP clients without elicitation support. Answers
 * go back only through the respond_mcp_confirmation command, which the
 * backend accepts from this window alone; every id answers exactly once.
 */
const McpConfirmPage = () => {
  const { t } = useTranslation()
  const mode = useThemeMode()
  // Mirrors the main window's default palette mapping (no user theme
  // settings here: this window must render without the app data providers).
  const theme = useMemo(() => {
    const dt = mode === 'light' ? defaultTheme : defaultDarkTheme
    return createTheme({
      palette: {
        mode,
        primary: { main: dt.primary_color },
        secondary: { main: dt.secondary_color },
        info: { main: dt.info_color },
        error: { main: dt.error_color },
        warning: { main: dt.warning_color },
        success: { main: dt.success_color },
        text: { primary: dt.primary_text, secondary: dt.secondary_text },
        background: {
          paper: dt.background_color,
          default: dt.background_color,
        },
      },
      typography: { fontFamily: dt.font_family },
    })
  }, [mode])
  const [current, setCurrent] = useState<McpConfirmRequestView | null>(null)
  // Id of the prompt whose Allow button has finished arming; the arm timer
  // below sets it, so Allow stays disabled briefly against reflex clicks.
  const [armedId, setArmedId] = useState<string | null>(null)

  // Pull pending prompts on load (a prompt emitted before this window's
  // listener registered must not be lost), then follow live events.
  useEffect(() => {
    let disposed = false
    getPendingMcpConfirmations()
      .then((pending) => {
        if (!disposed && pending.length > 0) {
          setCurrent(pending[pending.length - 1])
        }
      })
      .catch(() => {})
    const unlistenRequest = onMcpConfirmRequest(setCurrent)
    const unlistenCancel = onMcpConfirmCancel((id) => {
      setCurrent((prev) => (prev?.id === id ? null : prev))
    })
    return () => {
      disposed = true
      unlistenRequest.then((f) => f()).catch(() => {})
      unlistenCancel.then((f) => f()).catch(() => {})
    }
  }, [])

  const currentId = current?.id ?? null
  useEffect(() => {
    if (currentId === null) return
    const timer = setTimeout(() => setArmedId(currentId), ALLOW_DELAY_MS)
    return () => clearTimeout(timer)
  }, [currentId])
  const allowReady = armedId === currentId && currentId !== null

  const respond = useCallback(
    (approved: boolean) => {
      if (!current) return
      const id = current.id
      setCurrent(null)
      respondMcpConfirmation(id, approved).catch(() => {})
    },
    [current],
  )

  // Esc dismisses = deny, matching the window-close behavior.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') respond(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [respond])

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Box
        sx={{
          height: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          p: 2,
          userSelect: 'none',
        }}
      >
        {current ? (
          <Paper elevation={3} sx={{ p: 2.5, width: '100%' }}>
            <Typography variant="h6" sx={{ mb: 1.5 }}>
              {t('settings.sections.mcp.confirmDialog.title')}
            </Typography>
            {current.remote && (
              <Alert severity="error" sx={{ mb: 1.5 }}>
                {t('settings.sections.mcp.confirmDialog.remoteWarning')}
              </Alert>
            )}
            <Typography variant="body2" color="text.secondary">
              {current.client ||
                t('settings.sections.mcp.confirmDialog.clientUnknown')}
              {' · '}
              {current.caller === 'static-token'
                ? t('settings.sections.mcp.confirmDialog.callerToken')
                : current.caller}
            </Typography>
            <Typography variant="body1" sx={{ mt: 1.5, fontWeight: 600 }}>
              {current.tool}
            </Typography>
            <Typography variant="body2" sx={{ mt: 0.5 }}>
              {current.description}
            </Typography>
            {current.args && current.args !== '{}' && (
              <Typography
                variant="caption"
                component="pre"
                sx={{
                  mt: 1,
                  p: 1,
                  display: 'block',
                  fontFamily: 'monospace',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  bgcolor: 'action.hover',
                  borderRadius: 1,
                }}
              >
                {current.args}
              </Typography>
            )}
            <Typography
              variant="caption"
              color="text.secondary"
              sx={{ display: 'block', mt: 1.5 }}
            >
              {t('settings.sections.mcp.confirmDialog.timeoutHint', {
                secs: current.timeout_secs,
              })}
            </Typography>
            <Box
              sx={{
                mt: 2,
                display: 'flex',
                justifyContent: 'flex-end',
                gap: 1,
              }}
            >
              <Button
                variant="outlined"
                color="inherit"
                startIcon={<BlockRounded />}
                autoFocus
                onClick={() => respond(false)}
              >
                {t('settings.sections.mcp.confirmDialog.deny')}
              </Button>
              <Button
                variant="contained"
                color="error"
                startIcon={<CheckRounded />}
                disabled={!allowReady}
                onClick={() => respond(true)}
              >
                {t('settings.sections.mcp.confirmDialog.allow')}
              </Button>
            </Box>
          </Paper>
        ) : (
          <Typography variant="body2" color="text.secondary">
            {t('settings.sections.mcp.confirmDialog.waiting')}
          </Typography>
        )}
      </Box>
    </ThemeProvider>
  )
}

export default McpConfirmPage
