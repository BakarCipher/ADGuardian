import { describe, expect, it } from 'vitest'
import { activeRun, date, type Run } from './api'

describe('assessment presentation', () => {
  it('polls pending states and stops at terminal states', () => {
    for (const status of ['queued', 'running', 'completed', 'failed', 'cancelled'] as const) {
      expect(activeRun({status} as Run)).toBe(status === 'queued' || status === 'running')
    }
  })
  it('distinguishes an unknown timestamp from a date', () => {
    expect(date(null)).toBe('Unobserved')
    expect(date(1700000000)).not.toBe('Unobserved')
  })
})
