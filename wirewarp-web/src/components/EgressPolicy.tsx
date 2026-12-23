import { useState } from 'react'
import { createPortal } from 'react-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useRole } from '../hooks/useRole'
import { lanClients } from '../lib/api'
import type { LanClient } from '../lib/types'
import { Badge, Button, Dialog } from './ui'

export function EgressPolicy({ client, disabled }: { client: LanClient; disabled: boolean }) {
  const [open, setOpen] = useState(false)
  const { canMutate } = useRole()
  const applied = client.egress_applied
  const count = client.egress_exceptions?.length ?? 0
  if (!client.egress_attachment_id) {
    return applied === false ? <Badge tone="warn">Unexpected gateway rule</Badge> : null
  }
  return (
    <div className="row" style={{ flexWrap: 'wrap' }}>
      <span title="Gateway routing rules at the last heartbeat">
        <Badge tone={applied == null ? 'neutral' : applied ? 'ok' : 'warn'}>
          {applied == null ? 'Unverified' : applied ? 'Applied' : 'Mismatch'}
        </Badge>
      </span>
      <Button size="sm" disabled={disabled} onClick={() => setOpen(true)}>
        Exceptions ({count})
      </Button>
      {open && createPortal(
        <ExceptionDialog client={client} editable={canMutate} close={() => setOpen(false)} />,
        document.body,
      )}
    </div>
  )
}

function ExceptionDialog({ client, editable, close }: { client: LanClient; editable: boolean; close: () => void }) {
  const qc = useQueryClient()
  const [text, setText] = useState(() => (client.egress_exceptions ?? []).join('\n'))
  const addresses = text.split(/[\s,]+/).filter(Boolean)
  const invalid = addresses.find((ip) => {
    const parts = ip.split('.')
    if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return true
    const first = Number(parts[0])
    return first === 127 || (first >= 224 && first <= 239) || ip.startsWith('169.254.') ||
      ip === '0.0.0.0' || ip === '255.255.255.255'
  })
  const validation = invalid ? 'Enter unicast IPv4 destinations without ports or subnet masks.'
    : addresses.length > 32 ? 'Enter at most 32 addresses.'
    : new Set(addresses).size !== addresses.length ? 'Remove duplicate addresses.' : null
  const save = useMutation({
    mutationFn: () => lanClients.setEgressExceptions(client.tunnel_client_id, client.id, addresses),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['lan-clients'] })
      close()
    },
  })
  return (
    <Dialog
      title="Egress exceptions"
      onClose={() => { if (!save.isPending) close() }}
      footer={<>
        <Button onClick={close} disabled={save.isPending}>{editable ? 'Cancel' : 'Close'}</Button>
        {editable && <Button variant="primary" disabled={!!validation || save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? 'Saving…' : 'Save exceptions'}
        </Button>}
      </>}
    >
      <p>Traffic from <span className="mono">{client.lan_ip}</span> to these destinations uses the gateway’s main routing table. Unpinning this client clears its exceptions.</p>
      <label className="col" style={{ gap: 6 }}>
        Destination IPv4 addresses
        <textarea
          className="textarea mono"
          rows={5}
          autoFocus
          spellCheck={false}
          readOnly={!editable || save.isPending}
          placeholder={editable ? 'One address per line, up to 32' : 'No exceptions'}
          value={text}
          aria-invalid={!!validation}
          onChange={(event) => { setText(event.target.value); save.reset() }}
        />
      </label>
      {(validation || save.error) && <div role="alert" style={{ color: 'var(--err)', overflowWrap: 'anywhere' }}>
        {validation || save.error?.message}
      </div>}
    </Dialog>
  )
}
