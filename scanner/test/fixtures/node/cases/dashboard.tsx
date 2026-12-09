// @ts-nocheck -- scanner fixture, not compiled
import React from "react";
import { publicEncrypt } from "crypto";

export function KeyUpload({ pem, onDone }: { pem: string; onDone: (b: string) => void }) {
  const submit = (secret: string) => {
    const wrapped = publicEncrypt(pem, Buffer.from(secret)); // pqshift:expect node.crypto.rsa-encrypt
    onDone(wrapped.toString("base64"));
  };
  return <button onClick={() => submit("x")}>Upload</button>;
}
