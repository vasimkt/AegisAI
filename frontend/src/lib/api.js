export function getStoredToken() {
  return localStorage.getItem('aegis_token') || '';
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem('aegis_token', token);
  } else {
    localStorage.removeItem('aegis_token');
  }
}

export async function apiRequest(path, options = {}) {
  const token = getStoredToken();
  const headers = {
    ...(options.body && !(options.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  const res = await fetch(path, { ...options, headers });
  const contentType = res.headers.get('content-type') || '';

  if (contentType.includes('text/csv')) {
    if (!res.ok) {
      throw new Error(`Export failed (HTTP ${res.status})`);
    }
    return res.text();
  }

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    if (typeof data?.detail === 'string') {
      msg = data.detail;
    } else if (Array.isArray(data?.detail)) {
      msg = data.detail.map((d) => d?.msg || JSON.stringify(d)).join('; ');
    } else if (typeof data?.message === 'string') {
      msg = data.message;
    }
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}
