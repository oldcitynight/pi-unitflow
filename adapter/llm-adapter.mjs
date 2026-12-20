// SPDX-License-Identifier: GPL-3.0-only
import { platformFetch, isLoopback } from '../platform/network.mjs'
import { readCompletion, isRetryableDirectTransportError } from './sse.mjs'
import { inputMeter } from '../platform/meter.mjs'

const DEFAULT_RETRY_BACKOFF_MS = Object.freeze([1000, 2000, 4000, 8000])
const DEFAULT_MAX_TRANSPORT_RETRIES = 4

async function sleepAbortable(ms, signal) {
  if (signal?.aborted) signal.throwIfAborted()
  if (ms <= 0) return
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    function onAbort() {
      clearTimeout(timer)
      reject(signal.reason ?? new Error('Aborted'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export function createLlm(config, { observation = () => ({}), directClient, resolveAuth } = {}) {
  // Standard session.prompt() owns a separate agent loop. Only explicit raw
  // completion bridges can supply the single exchange expected by Core.
  const native = directClient?.capabilities?.rawReasoning && directClient?.capabilities?.exactUsage &&
    typeof directClient.complete === 'function'
  function normalizeEndpoint(url, exact = false) {
    if (!url) return undefined
    const parsed = new URL(url)
    if (parsed.username || parsed.password || parsed.search || parsed.hash ||
        !(parsed.protocol === 'https:' || parsed.protocol === 'http:' && isLoopback(parsed.hostname))) {
      throw new Error('DIRECT_ENDPOINT_INVALID')
    }
    if (!exact) parsed.pathname = parsed.pathname.replace(/\/$/, '').replace(/(?:\/chat\/completions)?$/, '/chat/completions')
    return parsed.href
  }
  function route(base = config) {
    const host = observation(base) ?? {}
    const provider = base.provider === 'default' || !base.provider ? host.provider : base.provider
    const compatible = host.provider === provider ? host : {}
    const model = base.model === 'default' || !base.model ? compatible.model : base.model
    const direct = base.direct ?? {}
    const url = direct.endpoint ?? direct.baseUrl ?? compatible.baseURL
    const endpoint = normalizeEndpoint(url, Boolean(direct.endpoint))
    return { provider, model, endpoint, protocol: 'chat-completions', supportsImages: false,
      contextWindow: direct.contextWindow ?? compatible.contextWindow, reasoningEffort: direct.reasoningEffort,
      requestParameters: direct.requestParameters, transportKind: 'direct' }
  }
  function validateRoute(base = config, requested) {
    const direct = base.direct ?? {}
    const baseRoute = route(base)
    const current = requested ?? baseRoute
    const explicitDirect = Boolean(direct.endpoint || direct.baseUrl)
    const host = explicitDirect ? {} : (observation(current) ?? {})
    const usesHost = !explicitDirect && current.provider === host.provider
    const observedEndpoint = usesHost && host.baseURL ? normalizeEndpoint(host.baseURL, false) : undefined
    const endpoint = current.endpoint
      ? normalizeEndpoint(current.endpoint, true)
      : (explicitDirect ? baseRoute.endpoint : (observedEndpoint ?? baseRoute.endpoint))
    if (!endpoint) throw new Error('DIRECT_ENDPOINT_REQUIRED')
    if (direct.protocol && direct.protocol !== 'chat-completions' ||
        usesHost && host.api !== 'openai-completions') {
      throw new Error('DIRECT_CHAT_COMPLETIONS_ROUTE_REQUIRED')
    }
    if (!explicitDirect && (!usesHost || current.model !== host.model || !observedEndpoint)) {
      throw new Error('PI_PROVIDER_ROUTE_CHANGED')
    }
    if (usesHost && (endpoint !== observedEndpoint || new URL(endpoint).origin !== new URL(observedEndpoint).origin)) {
      throw new Error('PI_PROVIDER_ROUTE_CHANGED')
    }
    if (endpoint !== baseRoute.endpoint) throw new Error('PI_PROVIDER_ROUTE_CHANGED')
    return { direct, endpoint, host, usesHost, observedEndpoint }
  }
  const retryCounts = new Map()
  const retryChainRoot = new Map()
  function trackRetryAttempt(request) {
    const ord = request?.ordinal ?? request?.requestOrdinal
    const parent = request?.retryOf
    const root = (parent !== undefined && parent !== null)
      ? (retryChainRoot.get(parent) ?? parent)
      : (ord ?? request)
    if (ord !== undefined && ord !== null) {
      retryChainRoot.set(ord, root)
      while (retryChainRoot.size > 512) {
        retryChainRoot.delete(retryChainRoot.keys().next().value)
      }
    }
    const prev = retryCounts.get(root) ?? 0
    retryCounts.set(root, prev + 1)
    while (retryCounts.size > 256) {
      retryCounts.delete(retryCounts.keys().next().value)
    }
    return prev + 1
  }
  return {
    validateAdmission(base) {
      if (native) return observation()
      const { usesHost, host } = validateRoute(base)
      if (!usesHost) return
      const live = observation()
      if (host.model !== live?.model || host.provider !== live.provider || host.api !== live.api || host.baseURL !== live.baseURL) {
        throw new Error('PI_PROVIDER_ROUTE_CHANGED')
      }
      return host
    },
    resolveRoute: ({ baseConfig } = {}) => route(baseConfig),
    metering: (native && directClient.metering) || inputMeter(config.direct ?? {}),
    serializeRequest: payload => payload,
    async shouldRetryTransport(request, error, options = {}) {
      const direct = options.config?.direct ?? config.direct ?? {}
      const retryCfg = direct.transportRetry
      if (retryCfg === false) return false
      const signal = options.signal
      if (signal?.aborted) return false
      if (!isRetryableDirectTransportError(error)) return false
      const maxRetries = Number.isInteger(retryCfg?.maxRetries) && retryCfg.maxRetries >= 0
        ? retryCfg.maxRetries
        : DEFAULT_MAX_TRANSPORT_RETRIES
      if (maxRetries <= 0) return false
      const attempt = trackRetryAttempt(request)
      if (attempt > maxRetries) return false
      const schedule = Array.isArray(retryCfg?.backoffMs) && retryCfg.backoffMs.length
        ? retryCfg.backoffMs
        : DEFAULT_RETRY_BACKOFF_MS
      const baseDelay = Number(schedule[Math.min(attempt - 1, schedule.length - 1)] ?? 1000)
      const retryAfterMs = Number(error?.retryAfterMs ?? 0)
      const jitter = retryCfg?.jitterMs === 0 ? 0 : Math.floor(Math.random() * Math.min(500, Math.max(0, baseDelay)))
      const delay = Math.max(baseDelay, retryAfterMs) + jitter
      try {
        await sleepAbortable(delay, signal)
      } catch {
        return false
      }
      return !signal?.aborted
    },
    async complete(payload, options = {}) {
      if (native) return directClient.complete(payload, options)
      const { direct, endpoint, host, usesHost, observedEndpoint } = validateRoute(options.config, options.route)
      let auth
      if (usesHost && !direct.apiKeyEnv) {
        if (!observedEndpoint || new URL(endpoint).origin !== new URL(observedEndpoint).origin) {
          throw new Error('PI_PROVIDER_ROUTE_CHANGED')
        }
        auth = await resolveAuth?.({ ...host, endpoint })
      }
      const key = direct.apiKeyEnv ? process.env[direct.apiKeyEnv] : auth?.apiKey
      if (direct.apiKeyEnv && !key) throw new Error('DIRECT_CREDENTIAL_MISSING')
      const signal = options.signal ?? new AbortController().signal
      const body = JSON.stringify(payload)
      const headers = new Headers(auth?.headers)
      headers.set('content-type', 'application/json')
      headers.set('accept', 'text/event-stream')
      if (key && !headers.has('authorization')) headers.set('authorization', 'Bearer ' + key)
      const response = await platformFetch(endpoint, { method: 'POST', body, headers, signal, redirect: 'error' })
      const meta = { httpStatus: response.status, serverRequestId: response.headers.get('x-request-id'), endpoint }
      options.onTransportEvent?.(meta)
      try {
        const result = await readCompletion(response, { signal, model: payload.model,
          direct: { responseModelAliases: [], ...direct }, maxResponseBytes: direct.maxResponseBytes ?? null,
          onProgress: options.onProgress, onDelta: options.onDelta })
        return { ...result, ...meta, requestBytes: Buffer.byteLength(body), finishReason: result.finish,
          toolCalls: result.message.tool_calls ?? [] }
      } catch (error) {
        if (error && (typeof error === 'object' || typeof error === 'function')) {
          try { Object.assign(error, meta) } catch {}
        }
        throw error
      }
    },
  }
}
