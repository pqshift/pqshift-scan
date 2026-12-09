import * as jose from 'jose';

const secret = new TextEncoder().encode(process.env.SESSION_SECRET);

export async function sessionToken(sub) {
  return new jose.SignJWT({ sub })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime('2h')
    .sign(secret);
}
