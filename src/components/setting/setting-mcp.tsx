import {
  ContentCopyRounded,
  ExpandMoreRounded,
  ListAltRounded,
  RefreshRounded,
  VisibilityOffRounded,
  VisibilityRounded,
} from '@mui/icons-material'
import {
  Alert,
  Box,
  Button,
  Collapse,
  IconButton,
  List,
  ListSubheader,
  MenuItem,
  Select,
  TextField,
  Typography,
} from '@mui/material'
import type { SxProps, Theme } from '@mui/material'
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

// Opaque fill so inputs stay readable over a custom background image.
const inputSx: SxProps<Theme> = {
  bgcolor: ({ palette }) => (palette.mode === 'dark' ? '#282a36' : '#ffffff'),
  borderRadius: 1,
}

const GroupHeader = ({ label }: { label: string }) => (
  <ListSubheader
    disableSticky
    sx={{
      background: 'transparent',
      fontSize: '13px',
      fontWeight: 700,
      color: 'text.secondary',
      lineHeight: '32px',
    }}
  >
    {label}
  </ListSubheader>
)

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
      'update_proxy_provider',
      'healthcheck_proxy_provider',
      'update_rule_provider',
      'update_geo',
      'smart_select',
      'undo_last_change',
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
      'delete_scene',
      'add_custom_rule',
      'delete_custom_rule',
      'revoke_oauth_client',
      'confirm_action',
    ],
  },
]

// Public URL clients should use. `0.0.0.0` / `::` bind addresses are not
// routable, and bare IPv6 hosts need brackets inside a URL.
const connectUrl = (s: McpStateView): string => {
  if (s.bind_addr) {
    const addr = s.bind_addr
    const port = addr.slice(addr.lastIndexOf(':') + 1)
    if (addr.startsWith('0.0.0.0:') || addr.startsWith('[::]:')) {
      return `http://127.0.0.1:${port}/mcp`
    }
    return `http://${addr}/mcp`
  }
  const host =
    s.host === '0.0.0.0' || s.host === '::' || s.host === '[::]'
      ? '127.0.0.1'
      : s.host
  const bracketed =
    host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
  return `http://${bracketed}:${s.port}/mcp`
}

const DISABLED_GROUP_IDS = ['query', 'write', 'destructive', 'network'] as const

const GROUP_LABEL_KEYS = {
  query: 'settings.sections.mcp.groups.query',
  write: 'settings.sections.mcp.groups.write',
  destructive: 'settings.sections.mcp.groups.destructive',
  network: 'settings.sections.mcp.groups.network',
} as const

const CONFIRM_MODE_IDS = ['native', 'token', 'strict'] as const
type ConfirmMode = (typeof CONFIRM_MODE_IDS)[number]

const CONFIRM_MODE_LABEL_KEYS = {
  native: 'settings.sections.mcp.confirmModes.native',
  token: 'settings.sections.mcp.confirmModes.token',
  strict: 'settings.sections.mcp.confirmModes.strict',
} as const

const CONFIRM_MODE_HINT_KEYS = {
  native: 'settings.sections.mcp.confirmModeHints.native',
  token: 'settings.sections.mcp.confirmModeHints.token',
  strict: 'settings.sections.mcp.confirmModeHints.strict',
} as const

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
  const [hostsText, setHostsText] = useState('')
  const confirmMode: ConfirmMode = state
    ? state.require_human_confirmation
      ? 'strict'
      : state.allow_self_confirm
        ? 'token'
        : 'native'
    : 'native'
  const [toolsOpen, setToolsOpen] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [auditFilter, setAuditFilter] = useState('')
  const [auditOutcome, setAuditOutcome] = useState('all')

  const refresh = useLockFn(async () => {
    try {
      const [nextState, entries] = await Promise.all([
        getMcpState(),
        getMcpAuditTail(
          50,
          auditFilter.trim() || null,
          auditOutcome === 'all' ? null : auditOutcome,
        ),
      ])
      setState(nextState)
      setPortText(String(nextState.port))
      setHostsText(nextState.allowed_hosts.join(', '))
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

  // The backend filters now (searching rotated backups too), so refetch when
  // the audit filters change instead of filtering the last 50 client-side.
  // Debounced: the fetch re-parses the log files server-side each time.
  useEffect(() => {
    let cancelled = false
    const timer = setTimeout(() => {
      getMcpAuditTail(
        50,
        auditFilter.trim() || null,
        auditOutcome === 'all' ? null : auditOutcome,
      )
        .then((entries) => {
          if (!cancelled) {
            setAudit(
              entries.map((entry, position) => ({
                ...entry,
                entryKey: `${position}-${entry.ts_unix}`,
              })),
            )
          }
        })
        .catch((err) => onError(err))
    }, 300)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [auditFilter, auditOutcome, onError])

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
          | 'oauth_enabled'
          | 'require_confirmation'
          | 'read_only'
          | 'require_human_confirmation'
          | 'disabled_tool_groups'
          | 'allowed_hosts'
          | 'allow_self_confirm'
        >
      >,
    ) => {
      if (!state) return
      const merged = { ...state, ...patch }
      const next = await setMcpOptions(
        merged.oauth_enabled,
        merged.require_confirmation,
        merged.read_only,
        merged.require_human_confirmation,
        merged.disabled_tool_groups,
        merged.allowed_hosts,
        merged.allow_self_confirm,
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
    const config = JSON.stringify(
      {
        mcpServers: {
          'clash-verge': {
            url: connectUrl(state),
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
    await navigator.clipboard.writeText(connectUrl(state))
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
      <Box
        sx={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'flex-start',
          columnGap: 2,
        }}
      >
        <Box sx={{ width: { xs: '100%', md: 'calc(50% - 8px)' } }}>
          <List
            subheader={
              <GroupHeader
                label={t('settings.sections.mcp.subsections.basic')}
              />
            }
          >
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
                    setState((prev) =>
                      prev ? { ...prev, enabled: !enabled } : prev,
                    )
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
                sx={[{ width: 120 }, inputSx]}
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
              stacked
            >
              <Button
                size="small"
                variant="outlined"
                startIcon={<ContentCopyRounded fontSize="small" />}
                onClick={onCopyClientConfig}
                sx={{ whiteSpace: 'nowrap' }}
              >
                {t('settings.sections.mcp.actions.copyConfig')}
              </Button>
              <Button
                size="small"
                variant="outlined"
                startIcon={<ContentCopyRounded fontSize="small" />}
                onClick={onCopyServerUrl}
                sx={{ whiteSpace: 'nowrap' }}
              >
                {t('settings.sections.mcp.actions.copyUrl')}
              </Button>
            </SettingItem>
          </List>
        </Box>

        <Box sx={{ width: { xs: '100%', md: 'calc(50% - 8px)' } }}>
          <List
            subheader={
              <GroupHeader
                label={t('settings.sections.mcp.subsections.security')}
              />
            }
          >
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
                    setState((prev) =>
                      prev ? { ...prev, read_only: !v } : prev,
                    )
                    throw err
                  }
                }}
              >
                <Switch edge="end" />
              </GuardState>
            </SettingItem>

            <SettingItem
              data-setting-target="settings.sections.mcp.fields.confirmMode"
              label={t('settings.sections.mcp.fields.confirmMode')}
              secondary={t(CONFIRM_MODE_HINT_KEYS[confirmMode])}
              stacked
            >
              <Select
                size="small"
                sx={[{ width: 220 }, inputSx]}
                value={confirmMode}
                onChange={(e) => {
                  const mode = e.target.value as ConfirmMode
                  applyOptions({
                    require_human_confirmation: mode === 'strict',
                    allow_self_confirm: mode === 'token',
                  }).catch(onError)
                }}
              >
                {CONFIRM_MODE_IDS.map((mode) => (
                  <MenuItem key={mode} value={mode}>
                    {t(CONFIRM_MODE_LABEL_KEYS[mode])}
                  </MenuItem>
                ))}
              </Select>
            </SettingItem>

            <SettingItem
              data-setting-target="settings.sections.mcp.subsections.advanced"
              label={t('settings.sections.mcp.subsections.advanced')}
              extra={
                <ExpandMoreRounded
                  fontSize="small"
                  sx={{
                    ml: 0.5,
                    transition: 'transform 150ms',
                    transform: advancedOpen ? 'rotate(180deg)' : 'none',
                  }}
                />
              }
              onClick={() => setAdvancedOpen((v) => !v)}
            />
            <Collapse in={advancedOpen}>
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
                    setState((prev) =>
                      prev ? { ...prev, oauth_enabled: v } : prev,
                    )
                  }}
                  onGuard={async (v) => {
                    try {
                      await applyOptions({ oauth_enabled: v })
                    } catch (err) {
                      setState((prev) =>
                        prev ? { ...prev, oauth_enabled: !v } : prev,
                      )
                      throw err
                    }
                  }}
                >
                  <Switch edge="end" />
                </GuardState>
              </SettingItem>

              <SettingItem
                data-setting-target="settings.sections.mcp.fields.allowedHosts"
                label={t('settings.sections.mcp.fields.allowedHosts')}
                secondary={t('settings.sections.mcp.fields.allowedHostsHint')}
                stacked
              >
                <TextField
                  size="small"
                  sx={[{ flex: '1 1 180px', minWidth: 160 }, inputSx]}
                  placeholder="tunnel.example.com"
                  value={hostsText}
                  onChange={(e) => setHostsText(e.target.value)}
                />
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => {
                    const hosts = hostsText
                      .split(/[,\s]+/)
                      .map((h) => h.trim())
                      .filter(Boolean)
                    applyOptions({ allowed_hosts: hosts }).catch(onError)
                  }}
                >
                  {t('settings.sections.mcp.actions.save')}
                </Button>
              </SettingItem>
            </Collapse>
          </List>
        </Box>

        <Box sx={{ width: { xs: '100%', md: 'calc(50% - 8px)' } }}>
          <List
            subheader={
              <GroupHeader
                label={t('settings.sections.mcp.subsections.tools')}
              />
            }
          >
            <SettingItem
              data-setting-target="settings.sections.mcp.fields.disabledGroups"
              label={t('settings.sections.mcp.fields.disabledGroups')}
              secondary={t('settings.sections.mcp.fields.disabledGroupsHint')}
            />
            {DISABLED_GROUP_IDS.map((group) => (
              <SettingItem
                key={group}
                data-setting-target={`settings.sections.mcp.groups.${group}`}
                label={
                  <Box component="span" sx={{ pl: 1.5 }}>
                    {t(GROUP_LABEL_KEYS[group])}
                  </Box>
                }
              >
                <Switch
                  edge="end"
                  size="small"
                  checked={state?.disabled_tool_groups.includes(group) ?? false}
                  onChange={(_, checked) => {
                    if (!state) return
                    const nextGroups = checked
                      ? [...state.disabled_tool_groups, group]
                      : state.disabled_tool_groups.filter((g) => g !== group)
                    applyOptions({ disabled_tool_groups: nextGroups }).catch(
                      onError,
                    )
                  }}
                />
              </SettingItem>
            ))}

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
              stacked
            >
              <TextField
                size="small"
                sx={[{ width: 140 }, inputSx]}
                placeholder={t(
                  'settings.sections.mcp.auditFilter.toolPlaceholder',
                )}
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
              />
              <Select
                size="small"
                sx={[{ width: 124 }, inputSx]}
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
              <Box sx={{ px: 2, pb: 1, maxHeight: 240, overflowY: 'auto' }}>
                {audit
                  .filter(
                    (entry) =>
                      (auditOutcome === 'all' ||
                        entry.outcome === auditOutcome) &&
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
                          entry.outcome === 'ok'
                            ? 'text.secondary'
                            : 'error.main',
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
          </List>
        </Box>
      </Box>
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
                {present.join('\u3001')}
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
