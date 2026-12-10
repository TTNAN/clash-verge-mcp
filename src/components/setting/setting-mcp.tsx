import {
  ContentCopyRounded,
  ListAltRounded,
  RefreshRounded,
  VisibilityOffRounded,
  VisibilityRounded,
} from '@mui/icons-material'
import {
  Alert,
  Box,
  Button,
  IconButton,
  MenuItem,
  Select,
  TextField,
  Typography,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import dayjs from 'dayjs'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { BaseDialog, Switch, switchChangeValue } from '@/components/base'
import {
  getMcpAuditTail,
  getMcpState,
  regenerateMcpToken,
  setMcpConfig,
  setMcpOptions,
} from '@/services/cmds'
import type { McpAuditEntryView, McpStateView } from '@/services/cmds'
import { showNotice } from '@/services/notice-service'

import { GuardState } from './mods/guard-state'
import { SettingItem, SettingList } from './mods/setting-comp'

const DEFAULT_PORT = 39127

// Grouping of the MCP tool catalog shown in the tools dialog. Mirrors the
// server-side annotations (docs/mcp-remote-access.md keeps the same list).
const TOOL_GROUPS: { key: string; tools: string[] }[] = [
  {
    key: 'read',
    tools: [
      'get_version',
      'get_proxies',
      'get_mode',
      'get_base_config',
      'get_connections',
      'get_rules',
      'get_rule_providers',
      'get_proxy_providers',
      'test_group_delay',
      'sample_traffic',
      'list_profiles',
      'get_verge_config',
      'get_runtime_yaml',
      'get_runtime_logs',
      'get_profile_content',
      'list_scenes',
      'list_custom_rules',
      'diagnose_domain',
      'get_server_status',
      'list_oauth_clients',
    ],
  },
  {
    key: 'write',
    tools: [
      'select_node',
      'switch_mode',
      'set_log_level',
      'save_scene',
      'delete_scene',
      'update_proxy_provider',
      'healthcheck_proxy_provider',
      'update_rule_provider',
      'update_geo',
      'smart_select',
      'undo_last_change',
      'confirm_action',
      'cancel_action',
    ],
  },
  {
    key: 'destructive',
    tools: [
      'close_all_connections',
      'close_connection',
      'flush_fakeip_cache',
      'flush_dns_cache',
      'restart_core',
      'switch_profile',
      'refresh_profile',
      'apply_scene',
      'set_system_proxy',
      'set_tun_mode',
      'set_mixed_port',
      'import_profile',
      'create_profile',
      'delete_profile',
      'add_custom_rule',
      'delete_custom_rule',
      'revoke_oauth_client',
    ],
  },
]

interface Props {
  onError: (err: Error) => void
}

const SettingMcp = ({ onError }: Props) => {
  const { t } = useTranslation()
  const [state, setState] = useState<McpStateView | null>(null)
  // entryKey is assigned at fetch time: identical calls (same second, tool,
  // args) would otherwise collide on the React key.
  const [audit, setAudit] = useState<
    (McpAuditEntryView & { entryKey: string })[]
  >([])
  const [tokenVisible, setTokenVisible] = useState(false)
  const [confirmRegenerate, setConfirmRegenerate] = useState(false)
  const [portText, setPortText] = useState('')
  const [toolsOpen, setToolsOpen] = useState(false)
  const [auditFilter, setAuditFilter] = useState('')
  const [auditOutcome, setAuditOutcome] = useState('all')

  const refresh = useLockFn(async () => {
    try {
      const [nextState, entries] = await Promise.all([
        getMcpState(),
        getMcpAuditTail(50),
      ])
      setState(nextState)
      setPortText(String(nextState.port))
      setAudit(
        entries.map((entry, position) => ({
          ...entry,
          entryKey: `${position}-${entry.ts_unix}`,
        })),
      )
    } catch (err: any) {
      onError(err)
    }
  })

  useEffect(() => {
    refresh()
  }, [refresh])

  const applyConfig = useLockFn(async (enabled: boolean, port: number) => {
    const next = await setMcpConfig(enabled, port)
    setState(next)
    showNotice.success('settings.sections.mcp.feedback.updated', 1000)
  })

  const commitPort = useLockFn(async () => {
    if (!state) return
    const port = Number(portText)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setPortText(String(state.port))
      showNotice.error('settings.sections.mcp.feedback.invalidPort')
      return
    }
    if (port === state.port) return
    try {
      await applyConfig(state.enabled, port)
    } catch (err: any) {
      setPortText(String(state.port))
      onError(err)
    }
  })

  const applyOptions = useLockFn(
    async (
      patch: Partial<
        Pick<
          McpStateView,
          'oauth_enabled' | 'require_confirmation' | 'read_only'
        >
      >,
    ) => {
      if (!state) return
      const merged = { ...state, ...patch }
      const next = await setMcpOptions(
        merged.oauth_enabled,
        merged.require_confirmation,
        merged.read_only,
      )
      setState(next)
      showNotice.success('settings.sections.mcp.feedback.updated', 1000)
    },
  )

  const onCopyToken = useLockFn(async () => {
    if (!state) return
    await navigator.clipboard.writeText(state.token)
    showNotice.success('settings.sections.mcp.feedback.tokenCopied', 1000)
  })

  const onCopyClientConfig = useLockFn(async () => {
    if (!state) return
    const addr = state.bind_addr ?? `${state.host}:${state.port}`
    const config = JSON.stringify(
      {
        mcpServers: {
          'clash-verge': {
            url: `http://${addr}/mcp`,
            headers: { Authorization: `Bearer ${state.token}` },
          },
        },
      },
      null,
      2,
    )
    await navigator.clipboard.writeText(config)
    showNotice.success('settings.sections.mcp.feedback.configCopied', 1000)
  })

  const onCopyServerUrl = useLockFn(async () => {
    if (!state) return
    const addr = state.bind_addr ?? `${state.host}:${state.port}`
    await navigator.clipboard.writeText(`http://${addr}/mcp`)
    showNotice.success('settings.sections.mcp.feedback.urlCopied', 1000)
  })

  const onRegenerateToken = useLockFn(async () => {
    setConfirmRegenerate(false)
    try {
      const next = await regenerateMcpToken()
      setState(next)
      showNotice.success('settings.sections.mcp.feedback.tokenRegenerated')
    } catch (err: any) {
      onError(err)
    }
  })

  return (
    <SettingList title={t('settings.sections.mcp.title')}>
      <Alert severity="warning" sx={{ mx: 2, mb: 1 }}>
        {t('settings.sections.mcp.banner')}
      </Alert>
      <SettingItem
        data-setting-target="settings.sections.mcp.toggles.enable"
        label={t('settings.sections.mcp.toggles.enable')}
      >
        <GuardState
          value={state?.enabled ?? false}
          valueProps="checked"
          onCatch={onError}
          onFormat={switchChangeValue}
          onChange={(enabled) => {
            setState((prev) => (prev ? { ...prev, enabled } : prev))
          }}
          onGuard={async (enabled) => {
            try {
              await applyConfig(enabled, state?.port ?? DEFAULT_PORT)
            } catch (err) {
              setState((prev) => (prev ? { ...prev, enabled: !enabled } : prev))
              throw err
            }
          }}
        >
          <Switch edge="end" />
        </GuardState>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.fields.port"
        label={t('settings.sections.mcp.fields.port')}
        secondary={t('settings.sections.mcp.fields.portHint')}
      >
        <TextField
          size="small"
          sx={{ width: 120 }}
          value={portText}
          onChange={(e) => setPortText(e.target.value)}
          onBlur={commitPort}
          onKeyDown={(e) => {
            if (e.key === 'Enter') commitPort()
          }}
          slotProps={{ htmlInput: { inputMode: 'numeric' } }}
        />
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.toggles.confirmation"
        label={t('settings.sections.mcp.toggles.confirmation')}
        secondary={t('settings.sections.mcp.toggles.confirmationHint')}
      >
        <GuardState
          value={state?.require_confirmation ?? true}
          valueProps="checked"
          onCatch={onError}
          onFormat={switchChangeValue}
          onChange={(v) => {
            setState((prev) =>
              prev ? { ...prev, require_confirmation: v } : prev,
            )
          }}
          onGuard={async (v) => {
            try {
              await applyOptions({ require_confirmation: v })
            } catch (err) {
              setState((prev) =>
                prev ? { ...prev, require_confirmation: !v } : prev,
              )
              throw err
            }
          }}
        >
          <Switch edge="end" />
        </GuardState>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.toggles.oauth"
        label={t('settings.sections.mcp.toggles.oauth')}
        secondary={t('settings.sections.mcp.toggles.oauthHint')}
      >
        <GuardState
          value={state?.oauth_enabled ?? false}
          valueProps="checked"
          onCatch={onError}
          onFormat={switchChangeValue}
          onChange={(v) => {
            setState((prev) => (prev ? { ...prev, oauth_enabled: v } : prev))
          }}
          onGuard={async (v) => {
            try {
              await applyOptions({ oauth_enabled: v })
            } catch (err) {
              setState((prev) => (prev ? { ...prev, oauth_enabled: !v } : prev))
              throw err
            }
          }}
        >
          <Switch edge="end" />
        </GuardState>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.toggles.readOnly"
        label={t('settings.sections.mcp.toggles.readOnly')}
        secondary={t('settings.sections.mcp.toggles.readOnlyHint')}
      >
        <GuardState
          value={state?.read_only ?? false}
          valueProps="checked"
          onCatch={onError}
          onFormat={switchChangeValue}
          onChange={(v) => {
            setState((prev) => (prev ? { ...prev, read_only: v } : prev))
          }}
          onGuard={async (v) => {
            try {
              await applyOptions({ read_only: v })
            } catch (err) {
              setState((prev) => (prev ? { ...prev, read_only: !v } : prev))
              throw err
            }
          }}
        >
          <Switch edge="end" />
        </GuardState>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.fields.token"
        label={t('settings.sections.mcp.fields.token')}
        secondary={
          <Typography
            component="span"
            variant="caption"
            sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}
          >
            {state
              ? tokenVisible
                ? state.token
                : '\u2022'.repeat(Math.min(state.token.length, 24))
              : '-'}
          </Typography>
        }
      >
        <IconButton
          size="small"
          title={t(
            tokenVisible
              ? 'settings.sections.mcp.actions.hide'
              : 'settings.sections.mcp.actions.show',
          )}
          onClick={() => setTokenVisible((v) => !v)}
        >
          {tokenVisible ? (
            <VisibilityOffRounded fontSize="small" />
          ) : (
            <VisibilityRounded fontSize="small" />
          )}
        </IconButton>
        <IconButton
          size="small"
          title={t('settings.sections.mcp.actions.copy')}
          onClick={onCopyToken}
        >
          <ContentCopyRounded fontSize="small" />
        </IconButton>
        <IconButton
          size="small"
          title={t('settings.sections.mcp.actions.regenerate')}
          onClick={() => setConfirmRegenerate(true)}
        >
          <RefreshRounded fontSize="small" />
        </IconButton>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.fields.clientConfig"
        label={t('settings.sections.mcp.fields.clientConfig')}
        secondary={t('settings.sections.mcp.fields.clientConfigHint')}
      >
        <Button
          size="small"
          variant="outlined"
          startIcon={<ContentCopyRounded fontSize="small" />}
          onClick={onCopyClientConfig}
          sx={{ mr: 1 }}
        >
          {t('settings.sections.mcp.actions.copyConfig')}
        </Button>
        <Button
          size="small"
          variant="outlined"
          startIcon={<ContentCopyRounded fontSize="small" />}
          onClick={onCopyServerUrl}
        >
          {t('settings.sections.mcp.actions.copyUrl')}
        </Button>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.fields.status"
        label={t('settings.sections.mcp.fields.status')}
        secondary={
          state?.running
            ? t('settings.sections.mcp.statuses.listening', {
                addr: state.bind_addr ?? `${state.host}:${state.port}`,
              })
            : t('settings.sections.mcp.statuses.stopped')
        }
      >
        <Box
          sx={{
            width: 10,
            height: 10,
            borderRadius: '50%',
            bgcolor: state?.running ? 'success.main' : 'text.disabled',
          }}
        />
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.fields.tools"
        label={t('settings.sections.mcp.fields.tools')}
        secondary={t('settings.sections.mcp.fields.toolsCount', {
          count: state?.tool_count ?? 0,
        })}
      >
        <IconButton
          size="small"
          title={t('settings.sections.mcp.actions.viewTools')}
          onClick={() => setToolsOpen(true)}
        >
          <ListAltRounded fontSize="small" />
        </IconButton>
      </SettingItem>

      <SettingItem
        data-setting-target="settings.sections.mcp.fields.audit"
        label={t('settings.sections.mcp.fields.audit')}
      >
        <TextField
          size="small"
          sx={{ width: 140, mr: 1 }}
          placeholder={t('settings.sections.mcp.auditFilter.toolPlaceholder')}
          value={auditFilter}
          onChange={(e) => setAuditFilter(e.target.value)}
        />
        <Select
          size="small"
          sx={{ width: 110, mr: 1 }}
          value={auditOutcome}
          onChange={(e) => setAuditOutcome(e.target.value)}
        >
          <MenuItem value="all">
            {t('settings.sections.mcp.auditFilter.outcomeAll')}
          </MenuItem>
          <MenuItem value="ok">ok</MenuItem>
          <MenuItem value="error">error</MenuItem>
          <MenuItem value="rejected">rejected</MenuItem>
          <MenuItem value="requested">requested</MenuItem>
        </Select>
        <IconButton
          size="small"
          title={t('settings.sections.mcp.actions.refresh')}
          onClick={refresh}
        >
          <RefreshRounded fontSize="small" />
        </IconButton>
      </SettingItem>
      {audit.length === 0 ? (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ px: 2, display: 'block', pb: 1 }}
        >
          {t('settings.sections.mcp.fields.auditEmpty')}
        </Typography>
      ) : (
        <Box sx={{ px: 2, pb: 1 }}>
          {audit
            .filter(
              (entry) =>
                (auditOutcome === 'all' || entry.outcome === auditOutcome) &&
                (!auditFilter.trim() ||
                  entry.tool
                    .toLowerCase()
                    .includes(auditFilter.trim().toLowerCase())),
            )
            .map((entry) => (
              <Typography
                key={entry.entryKey}
                variant="caption"
                component="div"
                sx={{
                  fontFamily: 'monospace',
                  color:
                    entry.outcome === 'ok' ? 'text.secondary' : 'error.main',
                }}
              >
                {entry.ts_unix
                  ? dayjs(entry.ts_unix * 1000).format('MM-DD HH:mm:ss')
                  : '--'}{' '}
                {entry.tool} {entry.outcome}
              </Typography>
            ))}
        </Box>
      )}
      <BaseDialog
        title={t('settings.sections.mcp.toolsDialog.title')}
        open={toolsOpen}
        cancelBtn={t('shared.actions.close')}
        contentSx={{ width: { xs: 320, sm: 480 }, userSelect: 'text' }}
        onCancel={() => setToolsOpen(false)}
        onClose={() => setToolsOpen(false)}
      >
        {TOOL_GROUPS.map((group) => {
          const present = group.tools.filter((name) =>
            (state?.tools ?? []).includes(name),
          )
          if (present.length === 0) return null
          const groupLabel =
            group.key === 'read'
              ? t('settings.sections.mcp.toolsDialog.group.read')
              : group.key === 'write'
                ? t('settings.sections.mcp.toolsDialog.group.write')
                : t('settings.sections.mcp.toolsDialog.group.destructive')
          return (
            <Box key={group.key} sx={{ mb: 1.5 }}>
              <Typography variant="subtitle2" sx={{ mb: 0.5 }}>
                {groupLabel} ({present.length})
              </Typography>
              <Typography
                variant="caption"
                component="div"
                color="text.secondary"
                sx={{ fontFamily: 'monospace', lineHeight: 1.8 }}
              >
                {present.join('、')}
              </Typography>
            </Box>
          )
        })}
      </BaseDialog>
      <BaseDialog
        title={t('settings.sections.mcp.confirmRegenerate.title')}
        open={confirmRegenerate}
        okBtn={t('shared.actions.confirm')}
        cancelBtn={t('shared.actions.cancel')}
        contentSx={{ width: { xs: 320, sm: 420 }, userSelect: 'text' }}
        onCancel={() => setConfirmRegenerate(false)}
        onClose={() => setConfirmRegenerate(false)}
        onOk={onRegenerateToken}
      >
        <Typography variant="body2">
          {t('settings.sections.mcp.confirmRegenerate.message')}
        </Typography>
      </BaseDialog>
    </SettingList>
  )
}

export default SettingMcp
