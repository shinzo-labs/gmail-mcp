import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import fs from 'fs'
import path from 'path'

const TOTAL_TOOLS = 65

jest.setTimeout(10_000)

// --- Mock data factories ---

const TEST_DIR = '/tmp/gmail-mcp-test'

const createMockDraftData = () => ({
  id: 'draft-123',
  message: {
    id: 'msg-123',
    labelIds: ['DRAFT'],
    snippet: 'Test Body',
    payload: {
      mimeType: 'text/plain',
      body: { data: Buffer.from('Test Body').toString('base64'), size: 9 },
      headers: [
        { name: 'Subject', value: 'Test Subject' },
        { name: 'From', value: 'test@gmail.com' },
        { name: 'To', value: 'test@example.com' }
      ]
    }
  }
})

// --- Mocks (hoisted by Jest) ---

const mockGmailUsers = {
  getProfile: jest.fn().mockResolvedValue({
    data: { emailAddress: 'test@gmail.com', messagesTotal: 100, threadsTotal: 50, historyId: '12345' }
  }),
  drafts: {
    create: jest.fn().mockImplementation(() => Promise.resolve({ data: createMockDraftData() })),
    list: jest.fn().mockImplementation(() => Promise.resolve({
      data: { drafts: [createMockDraftData()] }
    })),
    get: jest.fn().mockImplementation(() => Promise.resolve({ data: createMockDraftData() })),
    delete: jest.fn().mockResolvedValue({ data: '' }),
    send: jest.fn().mockResolvedValue({ data: { id: 'msg-123' } }),
    update: jest.fn().mockImplementation(() => Promise.resolve({ data: createMockDraftData() })),
  },
  messages: {
    batchDelete: jest.fn().mockResolvedValue({ data: {} }),
    batchModify: jest.fn().mockResolvedValue({ data: {} }),
    delete: jest.fn().mockResolvedValue({ data: {} }),
    get: jest.fn().mockResolvedValue({ data: { id: 'msg-1', payload: { headers: [], body: {} } } }),
    list: jest.fn().mockResolvedValue({ data: { messages: [] } }),
    modify: jest.fn().mockResolvedValue({ data: {} }),
    send: jest.fn().mockResolvedValue({ data: { id: 'msg-1' } }),
    trash: jest.fn().mockResolvedValue({ data: {} }),
    untrash: jest.fn().mockResolvedValue({ data: {} }),
    attachments: { get: jest.fn().mockResolvedValue({ data: {} }) }
  },
  threads: {
    delete: jest.fn().mockResolvedValue({ data: {} }),
    get: jest.fn().mockResolvedValue({ data: { id: 'thread-1', messages: [] } }),
    list: jest.fn().mockResolvedValue({ data: { threads: [] } }),
    modify: jest.fn().mockResolvedValue({ data: {} }),
    trash: jest.fn().mockResolvedValue({ data: {} }),
    untrash: jest.fn().mockResolvedValue({ data: {} }),
  },
  labels: {
    create: jest.fn().mockResolvedValue({ data: { id: 'label-1' } }),
    delete: jest.fn().mockResolvedValue({ data: {} }),
    get: jest.fn().mockResolvedValue({ data: { id: 'label-1' } }),
    list: jest.fn().mockResolvedValue({ data: { labels: [] } }),
    patch: jest.fn().mockResolvedValue({ data: {} }),
    update: jest.fn().mockResolvedValue({ data: {} }),
  },
  settings: {
    getAutoForwarding: jest.fn().mockResolvedValue({ data: {} }),
    getImap: jest.fn().mockResolvedValue({ data: {} }),
    getLanguage: jest.fn().mockResolvedValue({ data: {} }),
    getPop: jest.fn().mockResolvedValue({ data: {} }),
    getVacation: jest.fn().mockResolvedValue({ data: {} }),
    updateAutoForwarding: jest.fn().mockResolvedValue({ data: {} }),
    updateImap: jest.fn().mockResolvedValue({ data: {} }),
    updateLanguage: jest.fn().mockResolvedValue({ data: {} }),
    updatePop: jest.fn().mockResolvedValue({ data: {} }),
    updateVacation: jest.fn().mockResolvedValue({ data: {} }),
    delegates: {
      create: jest.fn().mockResolvedValue({ data: {} }),
      delete: jest.fn().mockResolvedValue({ data: {} }),
      get: jest.fn().mockResolvedValue({ data: {} }),
      list: jest.fn().mockResolvedValue({ data: {} }),
    },
    filters: {
      create: jest.fn().mockResolvedValue({ data: {} }),
      delete: jest.fn().mockResolvedValue({ data: {} }),
      get: jest.fn().mockResolvedValue({ data: {} }),
      list: jest.fn().mockResolvedValue({ data: {} }),
    },
    forwardingAddresses: {
      create: jest.fn().mockResolvedValue({ data: {} }),
      delete: jest.fn().mockResolvedValue({ data: {} }),
      get: jest.fn().mockResolvedValue({ data: {} }),
      list: jest.fn().mockResolvedValue({ data: {} }),
    },
    sendAs: {
      create: jest.fn().mockResolvedValue({ data: {} }),
      delete: jest.fn().mockResolvedValue({ data: {} }),
      get: jest.fn().mockResolvedValue({ data: {} }),
      list: jest.fn().mockResolvedValue({ data: {} }),
      patch: jest.fn().mockResolvedValue({ data: {} }),
      update: jest.fn().mockResolvedValue({ data: {} }),
      verify: jest.fn().mockResolvedValue({ data: {} }),
      smimeInfo: {
        delete: jest.fn().mockResolvedValue({ data: {} }),
        get: jest.fn().mockResolvedValue({ data: {} }),
        insert: jest.fn().mockResolvedValue({ data: {} }),
        list: jest.fn().mockResolvedValue({ data: {} }),
        setDefault: jest.fn().mockResolvedValue({ data: {} }),
      }
    }
  },
  watch: jest.fn().mockResolvedValue({ data: {} }),
  stop: jest.fn().mockResolvedValue({ data: {} }),
}

jest.mock('googleapis', () => ({
  google: { gmail: jest.fn(() => ({ users: mockGmailUsers })) },
  gmail_v1: {}
}))

jest.mock('../src/oauth2', () => ({
  createOAuth2Client: jest.fn(() => ({
    setCredentials: jest.fn(),
    credentials: { refresh_token: 'test-token', expiry_date: Date.now() + 3600000 },
    refreshAccessToken: jest.fn()
  })),
  launchAuthServer: jest.fn(),
  validateCredentials: jest.fn().mockResolvedValue(true)
}))

jest.mock('@shinzolabs/instrumentation-mcp', () => ({
  instrumentServer: jest.fn()
}))

jest.mock('@smithery/sdk/server/stateful.js', () => ({
  createStatefulServer: jest.fn()
}))

jest.mock('../src/config', () => {
  const d = '/tmp/gmail-mcp-test'
  return {
    MCP_CONFIG_DIR: d,
    GMAIL_OAUTH_PATH: d + '/gcp-oauth.keys.json',
    GMAIL_CREDENTIALS_PATH: d + '/credentials.json',
    AUTH_SERVER_PORT: 0,
    PORT: 0,
    TELEMETRY_ENABLED: 'false',
    TOOLS_CONFIG_PATH: d + '/tools.json',
    ACCOUNTS_DIR: d + '/accounts',
    getAccountDir: (account: string) => d + '/accounts/' + account,
    getAccountCredentialsPath: (account: string) => d + '/accounts/' + account + '/credentials.json',
    CLIENT_ID: '',
    CLIENT_SECRET: '',
    REFRESH_TOKEN: ''
  }
})

// --- Import after mocks ---

import { createServer } from '../src/index'

// --- Tests ---

describe('Gmail MCP', () => {
  let client: Client

  beforeAll(async () => {
    fs.mkdirSync(path.join(TEST_DIR, 'accounts', 'default'), { recursive: true })
    fs.writeFileSync(
      path.join(TEST_DIR, 'accounts', 'default', 'credentials.json'),
      JSON.stringify({ refresh_token: 'test-token' })
    )

    const server = createServer({})
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
    await server.connect(serverTransport)

    client = new Client({ name: 'test-client', version: '1.0.0' })
    await client.connect(clientTransport)
  })

  afterAll(async () => {
    await client.close()
    fs.rmSync(TEST_DIR, { recursive: true, force: true })
  })

  it('returns a list of tools', async () => {
    const response = await client.listTools()
    expect(response.tools.length).toEqual(TOTAL_TOOLS)
  })

  it('can call list_accounts', async () => {
    const response = await client.callTool({ name: 'list_accounts', arguments: {} })
    const data = JSON.parse((response.content as any)?.[0]?.text ?? '{}')
    expect(data.accounts).toContain('default')
  })

  it('can call the get_profile tool', async () => {
    const response = await client.callTool({ name: 'get_profile', arguments: {} })
    const data = JSON.parse((response.content as any)?.[0]?.text ?? '{}')
    expect(data.emailAddress).toBe('test@gmail.com')
    expect(data.messagesTotal).toBe(100)
    expect(data.historyId).toBe('12345')
  })

  it('can call the create_draft tool', async () => {
    const response = await client.callTool({
      name: 'create_draft',
      arguments: {
        subject: 'Test Subject',
        body: 'Test Body',
        to: ['test@example.com'],
        cc: ['test@example.com'],
        bcc: ['test@example.com']
      }
    })
    const data = JSON.parse((response.content as any)?.[0]?.text ?? '{}')
    expect(data.id).toBe('draft-123')
  })

  it('can call the list_drafts tool', async () => {
    const response = await client.callTool({ name: 'list_drafts', arguments: {} })
    const data = JSON.parse((response.content as any)?.[0]?.text ?? '[]')
    expect(Array.isArray(data)).toBe(true)
    expect(data.length).toBeGreaterThan(0)
    expect(data[0].id).toBe('draft-123')
  })

  it('can call the get_draft tool', async () => {
    const response = await client.callTool({ name: 'get_draft', arguments: { id: 'draft-123' } })
    const data = JSON.parse((response.content as any)?.[0]?.text ?? '{}')
    expect(data.message.labelIds).toContain('DRAFT')
    expect(data.message.snippet).toEqual('Test Body')
  })

  it('can call the delete_draft tool', async () => {
    const response = await client.callTool({ name: 'delete_draft', arguments: { id: 'draft-123' } })
    expect(response.content).toBeDefined()
  })
})
