import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { generateToken, verifyToken, createAuth } from '../index'

describe('Token Generation and Validation', () => {
  const secret = 'my-secret-key-12345'
  const payload = { userId: 123, username: 'testuser' }
  const expiresIn = 3600000 // 1 hora em milissegundos

  it('deve gerar um token válido', () => {
    const token = generateToken(payload, secret, expiresIn)

    expect(token).toBeDefined()
    expect(typeof token).toBe('string')
    expect(token.split('.').length).toBe(4) // IV, encrypted, tag, signature
  })

  it('deve validar e decodificar um token gerado', () => {
    const token = generateToken(payload, secret, expiresIn)
    const decoded:any = verifyToken(token, secret)

    expect(decoded).toBeDefined()
    expect(decoded).toEqual(payload)
    expect(decoded.userId).toBe(payload.userId)
    expect(decoded.username).toBe(payload.username)
  })
})

describe('createAuth', () => {
  const secret = 'test-secret-key'
  const payload = { userId: 456, email: 'test@example.com' }

  it('deve criar uma instância de autenticação com métodos generate, verify e middleware', () => {
    const auth = createAuth({ secret })

    expect(auth).toBeDefined()
    expect(typeof auth.generate).toBe('function')
    expect(typeof auth.verify).toBe('function')
    expect(typeof auth.middleware).toBe('function')
  })

  it('deve gerar e validar token usando createAuth', () => {
    const auth = createAuth({ secret, expiresIn: '1h' })
    
    const token = auth.generate(payload)
    expect(token).toBeDefined()
    expect(typeof token).toBe('string')
    expect(token.split('.').length).toBe(4)

    const decoded = auth.verify(token)
    expect(decoded).toEqual(payload)
  })

  it('deve aceitar diferentes formatos de expiresIn', () => {
    const auth1 = createAuth({ secret, expiresIn: '30m' })
    const auth2 = createAuth({ secret, expiresIn: '2h' })
    const auth3 = createAuth({ secret, expiresIn: '1d' })
    const auth4 = createAuth({ secret, expiresIn: 3600000 })

    expect(auth1.generate(payload)).toBeDefined()
    expect(auth2.generate(payload)).toBeDefined()
    expect(auth3.generate(payload)).toBeDefined()
    expect(auth4.generate(payload)).toBeDefined()
  })

  it('deve lançar erro quando secret não é fornecido', () => {
    expect(() => {
      createAuth({} as { secret: string })
    }).toThrow('secret é obrigatório')

    expect(() => {
      createAuth({ secret: '' })
    }).toThrow('secret é obrigatório')
  })

  it('deve usar expiresIn padrão de 1h quando não fornecido', () => {
    const auth = createAuth({ secret })
    const token = auth.generate(payload)
    const decoded = auth.verify(token)

    expect(decoded).toEqual(payload)
  })

  it('deve lançar erro ao validar token expirado', () => {
    const baseTime = Date.now()
    vi.setSystemTime(baseTime)
    
    const auth = createAuth({ secret, expiresIn: '1s' })
    const token = auth.generate(payload)
    
    // Token deve ser válido imediatamente
    expect(() => auth.verify(token)).not.toThrow()
    
    // Avançar o tempo em 2 segundos (mais que a expiração de 1s)
    vi.setSystemTime(baseTime + 2000)
    
    // Agora o token deve estar expirado
    expect(() => {
      auth.verify(token)
    }).toThrow('Token expirado')
    
    vi.useRealTimers()
  })
})

describe('Token Expiration', () => {
  const secret = 'expiration-test-secret'
  const payload = { userId: 789, name: 'test' }

  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('deve retornar erro ao validar token expirado usando generateToken', () => {
    const baseTime = Date.now()
    vi.setSystemTime(baseTime)
    
    const shortExpiration = 1000 // 1 segundo em milissegundos
    const token = generateToken(payload, secret, shortExpiration)
    
    // Token deve ser válido imediatamente
    expect(() => verifyToken(token, secret)).not.toThrow()
    
    // Avançar o tempo em 2 segundos
    vi.setSystemTime(baseTime + 2000)
    
    // Agora deve lançar erro de token expirado
    expect(() => {
      verifyToken(token, secret)
    }).toThrow('Token expirado')
  })

  it('deve validar token antes da expiração', () => {
    const baseTime = Date.now()
    vi.setSystemTime(baseTime)
    
    const auth = createAuth({ secret, expiresIn: '5s' })
    const token = auth.generate(payload)
    
    // Avançar apenas 3 segundos (ainda dentro do prazo)
    vi.setSystemTime(baseTime + 3000)
    
    // Token ainda deve ser válido
    const decoded = auth.verify(token)
    expect(decoded).toEqual(payload)
  })
})

