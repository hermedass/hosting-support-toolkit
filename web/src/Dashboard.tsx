import { useState, type ReactNode } from 'react'
import {
  Activity,
  Bell,
  Cpu,
  Database,
  HardDrive,
  Server,
  Users,
} from 'lucide-react'
import {
  api,
  Empty,
  State,
  Table,
  useLoad,
  when,
  metric,
  fa,
  label,
  type Row,
} from './shared'

const colors = [
  '#7b77ff',
  '#32b9ff',
  '#48dd91',
  '#ffbd4b',
  '#ff665c',
  '#728099',
]
function Box({
  title,
  link,
  children,
}: {
  title: string
  link?: string
  children: ReactNode
}) {
  return (
    <section className="card dashbox">
      <div className="section">
        <h2>{title}</h2>
        {link && <a href={'#' + link}>مشاهدهٔ همه ‹</a>}
      </div>
      {children}
    </section>
  )
}
function Trend({
  rows,
  keys,
  unit = '',
}: {
  rows: Row[]
  keys: string[]
  unit?: string
}) {
  const valid = keys.filter((k) =>
    rows.some((r) => typeof r.metrics?.[k] === 'number'),
  )
  if (!valid.length) return <Empty>نمونه‌ای در این بازه ثبت نشده است.</Empty>
  const values = rows.flatMap((r) =>
    valid.map((k) => Number(r.metrics[k]) || 0),
  )
  const peak = Math.max(1, ...values),
    t = rows.map((r) => Date.parse(r.observed_at)),
    start = Math.min(...t),
    duration = Math.max(1, Math.max(...t) - start)
  const x = (i: number) => 30 + (490 * (t[i] - start)) / duration,
    y = (v: number) => 120 - (105 * v) / peak
  return (
    <>
      <div className="graphkeys">
        {valid.map((k, i) => (
          <span key={k} style={{ color: colors[i] }}>
            {label(k)}
          </span>
        ))}
      </div>
      <svg
        viewBox="0 0 530 136"
        className="trend"
        aria-label="تاریخچهٔ داده‌های واقعی"
      >
        {[0, 1, 2, 3, 4].map((i) => (
          <g key={i}>
            <line
              x1="30"
              x2="526"
              y1={y((i * peak) / 4)}
              y2={y((i * peak) / 4)}
              stroke="#314152"
              strokeDasharray="3 4"
            />
            <text x="0" y={y((i * peak) / 4) + 3} fontSize="8" fill="#9aabbe">
              {fa((i * peak) / 4)}
            </text>
          </g>
        ))}
        {valid.map((k, c) => (
          <g key={k}>
            <path
              fill="none"
              stroke={colors[c]}
              strokeWidth="2"
              d={rows
                .map((r, i) =>
                  typeof r.metrics[k] === 'number'
                    ? (i === 0 || rows[i - 1].metrics[k] == null ? 'M' : 'L') +
                      x(i) +
                      ' ' +
                      y(r.metrics[k])
                    : '',
                )
                .join(' ')}
            />
            {rows.filter((r) => typeof r.metrics[k] === 'number').length ===
              1 &&
              rows.map(
                (r, i) =>
                  typeof r.metrics[k] === 'number' && (
                    <circle
                      key={i}
                      cx={x(i)}
                      cy={y(r.metrics[k])}
                      r="3"
                      fill={colors[c]}
                    />
                  ),
              )}
            <title>{label(k) + ' ' + unit}</title>
          </g>
        ))}
      </svg>
      <div className="chartlegend">
        <span>{when(start)}</span>
        <span>{when(Math.max(...t))}</span>
      </div>
    </>
  )
}
function Bars({ rows, k }: { rows: Row[]; k: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return rows.length ? (
    <div className="rankings">
      {rows.map((r, i) => (
        <a href={'#account/' + r.id} key={r.id}>
          <b dir="auto">{r.domain || r.username}</b>
          <i>
            <em
              style={{
                width: (100 * r.value) / max + '%',
                background: colors[i],
              }}
            />
          </i>
          <span>{metric(k, r.value)}</span>
        </a>
      ))}
    </div>
  ) : (
    <Empty>داده‌ای ثبت نشده است.</Empty>
  )
}
export function Dashboard({
  servers,
  scope,
  hours,
  tick,
}: {
  servers: Row[]
  scope: string
  hours: number
  tick: number
}) {
  const [rank, setRank] = useState('cpu_percent'),
    [mode, setMode] = useState('load'),
    [chosen, choose] = useState('')
  const list = servers.filter((s) => !scope || String(s.id) === scope),
    online = list.filter((s) => s.online)
  const target =
    list.find((s) => String(s.id) === chosen) ?? online[0] ?? list[0]
  const query = new URLSearchParams({ hours: String(hours) })
  if (scope) query.set('server_id', scope)
  const bundle = useLoad(
    () =>
      Promise.all([
        api('/control-center?' + query),
        api('/overview?' + query),
        api('/alerts?limit=4&' + query),
        api('/events?limit=5&' + query),
      ]),
    query + ':' + tick,
  )
  const history = useLoad<Row[]>(
    () =>
      target
        ? api('/servers/' + target.id + '/history?hours=' + hours)
        : Promise.resolve([]),
    [target?.id, hours, tick].join(':'),
  )
  if (!bundle.value) return <State error={bundle.error} />
  const [d, s, alerts, events] = bundle.value
  const traffic: Row[] = d.traffic
  const sum = (k: string) => traffic.reduce((v, r) => v + Number(r[k] ?? 0), 0)
  const requests = sum('requests'),
    groups = ['http_2xx', 'http_3xx', 'http_4xx', 'http_5xx'].map((k) => sum(k))
  groups.push(Math.max(0, requests - groups.reduce((a, b) => a + b, 0)))
  let pos = 0
  const gradient = groups
    .map((v, i) => {
      const a = pos
      pos += (100 * v) / Math.max(1, requests)
      return colors[i] + ' ' + a + '% ' + pos + '%'
    })
    .join(',')
  const avg = (k: string) => {
    const vals = online
      .map((s) => s.metrics?.[k])
      .filter((n) => typeof n === 'number')
    return vals.length
      ? fa(vals.reduce((a, b) => a + b, 0) / vals.length) + '٪'
      : '—'
  }
  const stats = [
    ['سرورها', fa(list.length), Server, fa(online.length) + ' آنلاین'],
    ['حساب‌ها', fa(s.accounts), Users, 'حساب ثبت‌شده'],
    ['میانگین CPU', avg('cpu_percent'), Cpu, 'سرورهای آنلاین'],
    ['میانگین حافظه', avg('memory_percent'), Database, 'سرورهای آنلاین'],
    ['میانگین دیسک', avg('disk_percent'), HardDrive, 'سرورهای آنلاین'],
    ['هشدارهای باز', fa(s.alerts), Bell, fa(s.critical) + ' بحرانی'],
  ] as const
  const services = list.flatMap((s) =>
    Object.entries(s.services ?? {}).map(([name, state]) => ({
      name,
      state,
      server: s.name,
    })),
  )
  const hist = history.value ?? []
  return (
    <>
      <div className="statstrip">
        {stats.map(([name, value, Icon, detail], i) => (
          <article key={name}>
            <i style={{ color: colors[i] }}>
              <Icon size={20} />
            </i>
            <small>{name}</small>
            <strong>{value}</strong>
            <span>{detail}</span>
          </article>
        ))}
      </div>
      <div className="dashgrid">
        <Box title="نمای کلی سیستم">
          <div className="graphcontrols">
            <select
              aria-label="سرور نمودار"
              value={target?.id ?? ''}
              onChange={(e) => choose(e.target.value)}
            >
              {list.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
            <select
              aria-label="سنجه"
              value={mode}
              onChange={(e) => setMode(e.target.value)}
            >
              {Object.entries({
                load: 'بار سیستم',
                cpu: 'CPU',
                ram: 'RAM',
                net: 'شمارنده‌های شبکه',
              }).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </div>
          {history.error ? (
            <State error={history.error} />
          ) : (
            <Trend
              rows={hist}
              keys={
                mode === 'load'
                  ? ['load1', 'load5', 'load15']
                  : mode === 'cpu'
                    ? ['cpu_percent']
                    : mode === 'ram'
                      ? ['memory_percent']
                      : ['network_rx_bytes', 'network_tx_bytes']
              }
            />
          )}
        </Box>
        <Box title="حساب‌های پرمصرف" link="accounts">
          <div className="segments">
            {Object.entries({
              cpu_percent: 'CPU',
              memory_bytes: 'RAM',
              read_bytes_per_second: 'خواندن دیسک',
              process_count: 'پردازش',
            }).map(([k, v]) => (
              <button
                key={k}
                className={rank === k ? 'active' : ''}
                onClick={() => setRank(k)}
              >
                {v}
              </button>
            ))}
          </div>
          <Bars rows={d.rankings[rank]} k={rank} />
        </Box>
        <Box title="هشدارهای اخیر" link="alerts">
          {alerts.length ? (
            alerts.map((a: Row) => (
              <div className="feed" key={a.id}>
                <Bell
                  size={16}
                  color={a.severity === 'critical' ? '#ff6565' : '#e6a438'}
                />
                <div>
                  {a.message}
                  <small>{when(a.opened_at)}</small>
                </div>
              </div>
            ))
          ) : (
            <Empty>هشدار بازی وجود ندارد.</Empty>
          )}
        </Box>
        <Box title="وضعیت سرورها" link="servers">
          <Table
            rows={list.slice(0, 6)}
            cols={[
              ['سرور', (s) => s.name],
              ['CPU', (s) => metric('cpu_percent', s.metrics?.cpu_percent)],
              [
                'RAM',
                (s) => metric('memory_percent', s.metrics?.memory_percent),
              ],
              [
                'اتصال',
                (s) => (
                  <span className={'pill ' + (s.online ? 'green' : 'muted')}>
                    {s.online ? 'متصل' : 'قطع'}
                  </span>
                ),
              ],
            ]}
          />
        </Box>
        <Box title="وضعیت سرویس‌ها" link="services">
          <Table
            rows={services.slice(0, 7)}
            cols={[
              ['سرویس', (s) => s.name],
              ['سرور', (s) => s.server],
              ['وضعیت', (s) => label(String(s.state))],
            ]}
          />
        </Box>
        <Box title="رویدادهای اخیر" link="events">
          {events.length ? (
            events.map((e: Row) => (
              <a
                className="feed"
                key={e.id}
                href={
                  e.account_id
                    ? '#account/' + e.account_id + '/events/' + e.id
                    : '#events'
                }
              >
                <Activity size={15} />
                <div>
                  {e.message || e.kind}
                  <small>{when(e.observed_at)}</small>
                </div>
              </a>
            ))
          ) : (
            <Empty>رویدادی ثبت نشده است.</Empty>
          )}
        </Box>
      </div>
      <div className="dashbottom">
        <Box title="درخواست‌های وب">
          <strong>{traffic.length ? fa(requests) : '—'}</strong>
          <Trend
            rows={traffic.map((r) => ({
              metrics: { http_requests: r.requests },
              observed_at: new Date(
                r.bucket * d.bucket_seconds * 1000,
              ).toISOString(),
            }))}
            keys={['http_requests']}
          />
        </Box>
        <Box title="کدهای پاسخ HTTP">
          {requests ? (
            <>
              <div
                className="ring"
                style={{ background: 'conic-gradient(' + gradient + ')' }}
              >
                <b>{fa(requests)}</b>
              </div>
              <div className="graphkeys">
                {groups.map((v, i) => (
                  <span key={i} style={{ color: colors[i] }}>
                    {['2xx', '3xx', '4xx', '5xx', 'نامشخص'][i]} · {fa(v)}
                  </span>
                ))}
              </div>
            </>
          ) : (
            <Empty>درخواستی در بازه ثبت نشده است.</Empty>
          )}
        </Box>
        <Box title="بیشترین درخواست به حساب‌ها">
          <Bars rows={d.top_domains} k="http_requests" />
        </Box>
        <Box title={'روند منابع · ' + (target?.name ?? '—')}>
          <Trend
            rows={hist}
            keys={['cpu_percent', 'memory_percent', 'disk_percent']}
          />
        </Box>
      </div>
      <footer className="statusline">
        <span>
          Agent متصل · {fa(online.length)} / {fa(list.length)}
        </span>
        <span>زمان آخرین دریافت · {when(d.time)}</span>
        <span>Talvex Hosting Control Center</span>
      </footer>
    </>
  )
}
