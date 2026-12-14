import { useState, type FormEvent } from 'react'
import {
  api,
  Details,
  Empty,
  Table,
  State,
  useLoad,
  when,
  label,
  type Row,
} from './shared'
import { Thresholds } from './Insights'

export const workspaces: Record<string, string> = {
  processes: 'پردازش‌ها',
  performance: 'وب‌سایت‌ها',
  databases: 'دیتابیس‌ها',
  logs: 'لاگ‌ها',
  network: 'شبکه',
  services: 'سرویس‌ها',
  resources: 'منابع حساب‌ها',
  events: 'رویدادها',
  backups: 'بکاپ و بازیابی',
  assistant: 'دستیار تشخیص',
  integrity: 'امنیت فایل‌ها',
  notes: 'یادداشت‌ها',
  report: 'گزارش‌ها',
  settings: 'تنظیمات',
  integrations: 'اتصال‌ها',
  roles: 'نقش‌ها و دسترسی‌ها',
}
export function EventList({ scope, tick }: { scope: string; tick: number }) {
  const [page, set] = useState(0)
  const r = useLoad<Row[]>(
    () =>
      api(
        '/events?limit=50&offset=' +
          page * 50 +
          (scope ? '&server_id=' + scope : ''),
      ),
    [page, scope, tick].join(':'),
  )
  return (
    <section className="card">
      {r.value ? (
        <Table
          rows={r.value}
          cols={[
            ['زمان', (x) => when(x.observed_at)],
            ['نوع', (x) => x.kind],
            ['منبع', (x) => x.source],
            ['رویداد', (x) => x.message],
            [
              'حساب',
              (x) =>
                x.account_id ? (
                  <a href={'#account/' + x.account_id + '/events/' + x.id}>
                    بررسی رویداد
                  </a>
                ) : (
                  '—'
                ),
            ],
          ]}
        />
      ) : (
        <State error={r.error} />
      )}
      <div className="actions">
        <button disabled={!page} onClick={() => set(page - 1)}>
          قبلی
        </button>
        <button disabled={r.value?.length !== 50} onClick={() => set(page + 1)}>
          بعدی
        </button>
      </div>
    </section>
  )
}
export function Infra({
  page,
  servers,
  scope,
  me,
}: {
  page: string
  servers: Row[]
  scope: string
  me: Row
}) {
  const list = servers.filter((s) => !scope || String(s.id) === scope)
  const rows = list.flatMap((s) =>
    Object.entries(s.services ?? {}).map(([name, value]) => ({
      name,
      value,
      server: s.name,
    })),
  )
  if (page === 'services')
    return (
      <section className="card">
        <Table
          rows={rows}
          cols={[
            ['سرویس', (x) => x.name],
            ['سرور', (x) => x.server],
            ['وضعیت آخرین نمونه', (x) => label(String(x.value))],
          ]}
        />
      </section>
    )
  return (
    <>
      {!list.length && <Empty>سروری در این محدوده ثبت نشده است.</Empty>}
      {list.map((s) => (
        <section className="card" key={s.id}>
          <div className="section">
            <h2>{s.name}</h2>
            <small>{when(s.last_seen)}</small>
          </div>
          {page === 'settings' ? (
            <Thresholds id={s.id} role={me.role} />
          ) : page === 'integrations' ? (
            <>
              <Details data={s.capabilities ?? {}} />
              <a href="#servers">مدیریت اتصال Agent</a>
            </>
          ) : (
            <Details
              data={{
                hostname: s.hostname,
                network_rx_bytes: s.metrics?.network_rx_bytes,
                network_tx_bytes: s.metrics?.network_tx_bytes,
              }}
            />
          )}
        </section>
      ))}
    </>
  )
}
export function Roles({
  servers,
  tick,
  me,
}: {
  servers: Row[]
  tick: number
  me: Row
}) {
  const [seq, refresh] = useState(0),
    [chosen, set] = useState(0),
    [message, notify] = useState(''),
    [busy, wait] = useState(false)
  const r = useLoad<Row[]>(() => api('/operators'), tick + ':' + seq)
  const target = r.value?.find((o) => o.id === chosen)
  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const d = new FormData(e.currentTarget)
    wait(true)
    try {
      await api('/operators/' + chosen + '/access', 'PUT', {
        role: d.get('role'),
        disabled: d.has('disabled'),
        server_ids: d.getAll('server').map(Number),
      })
      set(0)
      refresh((x) => x + 1)
      notify('دسترسی ثبت شد.')
    } catch (err) {
      notify((err as Error).message)
    } finally {
      wait(false)
    }
  }
  return (
    <section className="card">
      <div className="section">
        <h2>مدیریت نقش و محدودهٔ سرور</h2>
        <a href="#operators">افزودن کارشناس</a>
      </div>
      {r.value ? (
        <Table
          rows={r.value}
          cols={[
            ['کارشناس', (x) => x.username],
            ['نقش', (x) => label(x.role)],
            ['وضعیت', (x) => (x.disabled ? 'غیرفعال' : 'فعال')],
            [
              'دسترسی',
              (x) =>
                x.id === me.id ? (
                  'حساب شما'
                ) : (
                  <button
                    onClick={() => {
                      set(x.id)
                      notify('')
                    }}
                  >
                    ویرایش
                  </button>
                ),
            ],
          ]}
        />
      ) : (
        <State error={r.error} />
      )}
      {target && (
        <form key={target.id} className="subitem" onSubmit={save}>
          <h2>{target.username}</h2>
          <label>
            نقش
            <select name="role" defaultValue={target.role}>
              {['support', 'senior', 'server_admin', 'super_admin'].map(
                (role) => (
                  <option key={role} value={role}>
                    {label(role)}
                  </option>
                ),
              )}
            </select>
          </label>
          <fieldset>
            <legend>سرورهای مجاز برای نقش محدود</legend>
            {servers.map((s) => (
              <label key={s.id} className="check">
                <input
                  type="checkbox"
                  name="server"
                  value={s.id}
                  defaultChecked={target.server_ids.includes(s.id)}
                />
                {s.name}
              </label>
            ))}
          </fieldset>
          <label className="check">
            <input
              type="checkbox"
              name="disabled"
              defaultChecked={target.disabled}
            />
            غیرفعال کردن حساب
          </label>
          <small>ثبت تغییر، نشست‌های کنونی این کارشناس را پایان می‌دهد.</small>
          <button disabled={busy}>ذخیرهٔ دسترسی</button>
        </form>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  )
}
