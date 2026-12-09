import { AddRounded, DeleteOutlineRounded } from '@mui/icons-material'
import {
  Autocomplete,
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  IconButton,
  List,
  ListItem,
  ListItemText,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import * as yaml from 'js-yaml'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { BaseDialog } from '@/components/base'
import { useAppRefreshers } from '@/providers/app-data-context'
import { readProfileFile, saveProfileFile } from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'
import type { TranslationKey } from '@/types/generated/i18n-keys'
import { parseYamlSafe } from '@/utils/yaml'

const MERGE_UID = 'Merge'

interface RuleTypeDef {
  name: string
  example?: string
  noResolve?: boolean
  contentOptional?: boolean
}

const RULE_TYPES: RuleTypeDef[] = [
  { name: 'DOMAIN', example: 'example.com' },
  { name: 'DOMAIN-SUFFIX', example: 'example.com' },
  { name: 'DOMAIN-KEYWORD', example: 'example' },
  { name: 'DOMAIN-REGEX', example: 'example.*' },
  { name: 'GEOSITE', example: 'google' },
  { name: 'GEOIP', example: 'CN', noResolve: true },
  { name: 'IP-CIDR', example: '192.168.0.0/16', noResolve: true },
  { name: 'IP-CIDR6', example: '2001:db8::/32', noResolve: true },
  { name: 'IP-ASN', example: '13335', noResolve: true },
  { name: 'IP-SUFFIX', example: '8.8.8.8/32', noResolve: true },
  { name: 'SRC-PORT', example: '8000-9000' },
  { name: 'DST-PORT', example: '443' },
  { name: 'PROCESS-NAME', example: 'curl' },
  { name: 'PROCESS-PATH', example: '/usr/bin/curl' },
  { name: 'NETWORK', example: 'udp' },
  { name: 'RULE-SET', example: 'my-rule-set' },
  { name: 'MATCH', contentOptional: true },
]

const BUILTIN_POLICIES = ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS']

interface Props {
  open: boolean
  onClose: () => void
}

export const CustomRulesDialog = ({ open, onClose }: Props) => {
  const { t } = useTranslation()
  const { refreshRules } = useAppRefreshers()

  const [mergeObj, setMergeObj] = useState<Record<string, unknown>>({})
  const [prependRules, setPrependRules] = useState<string[]>([])
  const [appendRules, setAppendRules] = useState<string[]>([])
  const [loaded, setLoaded] = useState(false)

  const [ruleType, setRuleType] = useState<RuleTypeDef>(RULE_TYPES[1])
  const [ruleContent, setRuleContent] = useState('')
  const [proxyPolicy, setProxyPolicy] = useState('DIRECT')
  const [position, setPosition] = useState<'first' | 'last'>('first')
  const [noResolve, setNoResolve] = useState(false)

  const load = useLockFn(async () => {
    try {
      const data = await readProfileFile(MERGE_UID)
      const obj = (parseYamlSafe(data) ?? {}) as Record<string, unknown>
      setMergeObj(obj)
      setPrependRules(
        Array.isArray(obj['prepend-rules'])
          ? (obj['prepend-rules'] as unknown[]).filter(
              (r): r is string => typeof r === 'string',
            )
          : [],
      )
      setAppendRules(
        Array.isArray(obj['append-rules'])
          ? (obj['append-rules'] as unknown[]).filter(
              (r): r is string => typeof r === 'string',
            )
          : [],
      )
      setLoaded(true)
    } catch (err: any) {
      showNotice.error(err)
      handleClose()
    }
  })

  useEffect(() => {
    if (open) {
      load()
    }
  }, [open, load])

  const handleClose = () => {
    setLoaded(false)
    setPrependRules([])
    setAppendRules([])
    onClose()
  }

  const buildRule = (): string | null => {
    const content = ruleContent.trim()
    if (!ruleType.contentOptional && !content) {
      showNotice.error(t('rules.page.custom.form.contentRequired'))
      return null
    }
    const head = ruleType.contentOptional
      ? ruleType.name
      : `${ruleType.name},${content}`
    return `${head},${proxyPolicy}${
      ruleType.noResolve && noResolve ? ',no-resolve' : ''
    }`
  }

  const handleAdd = useLockFn(async () => {
    const rule = buildRule()
    if (!rule) return
    const list = position === 'first' ? prependRules : appendRules
    if (list.includes(rule)) {
      showNotice.info(t('rules.page.custom.form.duplicate'))
      return
    }
    if (position === 'first') {
      setPrependRules((prev) => (prev.includes(rule) ? prev : [rule, ...prev]))
    } else {
      setAppendRules((prev) => (prev.includes(rule) ? prev : [...prev, rule]))
    }
    setRuleContent('')
  })

  const handleSave = useLockFn(async () => {
    const next = {
      ...mergeObj,
      'prepend-rules': prependRules,
      'append-rules': appendRules,
    }
    try {
      const data = yaml.dump(next, { forceQuotes: true })
      const result = await mutate(() => saveProfileFile(MERGE_UID, data), {
        id: 'save-profile-file:Merge',
        errorNotice: false,
      })
      if (!(result.ok && result.value === true)) {
        await load()
        return
      }
      showNotice.success('shared.feedback.notifications.saved')
      refreshRules()
      handleClose()
    } catch (err: any) {
      showNotice.error(err)
    }
  })

  const renderList = (
    title: string,
    rules: string[],
    onDelete: (rule: string) => void,
  ) => (
    <>
      <Typography variant="subtitle2" sx={{ mt: 1.5, mb: 0.5 }}>
        {title}
      </Typography>
      {rules.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          {t('rules.page.custom.empty')}
        </Typography>
      ) : (
        <List dense disablePadding>
          {rules.map((rule) => (
            <ListItem
              key={rule}
              disableGutters
              secondaryAction={
                <IconButton
                  edge="end"
                  size="small"
                  aria-label="delete"
                  onClick={() => onDelete(rule)}
                >
                  <DeleteOutlineRounded fontSize="small" />
                </IconButton>
              }
            >
              <ListItemText
                primary={rule}
                slotProps={{
                  primary: {
                    sx: {
                      fontFamily: 'monospace',
                      fontSize: 13,
                      wordBreak: 'break-all',
                    },
                  },
                }}
              />
            </ListItem>
          ))}
        </List>
      )}
    </>
  )

  return (
    <BaseDialog
      open={open}
      title={t('rules.page.custom.title')}
      okBtn={t('shared.actions.save')}
      cancelBtn={t('shared.actions.cancel')}
      onOk={handleSave}
      onCancel={handleClose}
      onClose={handleClose}
      contentSx={{ width: 560, maxWidth: '90vw' }}
    >
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {t('rules.page.custom.description')}
      </Typography>

      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
        <TextField
          select
          size="small"
          label={t('rules.page.custom.form.type')}
          value={ruleType.name}
          onChange={(e) => {
            const next = RULE_TYPES.find((r) => r.name === e.target.value)
            if (next) {
              setRuleType(next)
              setNoResolve(false)
            }
          }}
          sx={{ minWidth: 150 }}
        >
          {RULE_TYPES.map((r) => (
            <MenuItem key={r.name} value={r.name}>
              {t(`rules.modals.editor.ruleTypes.${r.name}` as TranslationKey)}
            </MenuItem>
          ))}
        </TextField>
        <TextField
          size="small"
          label={t('rules.page.custom.form.content')}
          placeholder={ruleType.example}
          value={ruleContent}
          disabled={ruleType.contentOptional}
          onChange={(e) => setRuleContent(e.target.value)}
          sx={{ flex: 1, minWidth: 140 }}
        />
        <Autocomplete
          size="small"
          freeSolo
          options={BUILTIN_POLICIES}
          value={proxyPolicy}
          onChange={(_, v) => setProxyPolicy(v || 'DIRECT')}
          onInputChange={(_, v) => setProxyPolicy(v)}
          renderInput={(params) => (
            <TextField {...params} label={t('rules.page.custom.form.policy')} />
          )}
          sx={{ minWidth: 130 }}
        />
        <TextField
          select
          size="small"
          label={t('rules.page.custom.form.position')}
          value={position}
          onChange={(e) => setPosition(e.target.value as 'first' | 'last')}
          sx={{ minWidth: 90 }}
        >
          <MenuItem value="first">{t('rules.page.custom.form.first')}</MenuItem>
          <MenuItem value="last">{t('rules.page.custom.form.last')}</MenuItem>
        </TextField>
        <Button
          variant="contained"
          size="small"
          startIcon={<AddRounded />}
          onClick={handleAdd}
          sx={{ alignSelf: 'center' }}
        >
          {t('rules.page.custom.form.add')}
        </Button>
        {ruleType.noResolve && (
          <FormControlLabel
            control={
              <Checkbox
                size="small"
                checked={noResolve}
                onChange={(e) => setNoResolve(e.target.checked)}
              />
            }
            label={t('rules.modals.editor.form.toggles.noResolve')}
            sx={{ alignSelf: 'center' }}
          />
        )}
      </Box>

      {loaded &&
        renderList(
          t('rules.page.custom.prependSection'),
          prependRules,
          (rule) => setPrependRules((prev) => prev.filter((r) => r !== rule)),
        )}
      {loaded &&
        renderList(t('rules.page.custom.appendSection'), appendRules, (rule) =>
          setAppendRules((prev) => prev.filter((r) => r !== rule)),
        )}
    </BaseDialog>
  )
}
