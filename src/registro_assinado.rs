//! SConnect (Fase 3): assinatura do registro de ID no hbbs (`RegisterPk`).
//!
//! Cada maquina ja tem um par Ed25519 proprio (`Config::get_key_pair`), cuja publica vai
//! no `RegisterPk.pk`. O cliente assina (id, uuid, pk) com a privada e manda em
//! `RegisterPk.signature`; o hbbs confere com a `pk` que veio na mesma mensagem.
//!
//! O que isso garante:
//! - agente antigo (sem assinatura) nao registra ID no servidor novo;
//! - ninguem registra um ID com a chave publica de outra maquina (precisa da privada).
//!
//! Sem data/hora de proposito: maquina com relogio errado (comum em PDV) nao pode
//! ficar sem registrar. Reinstalar/formatar continua funcionando como antes (a regra
//! de uuid/pk do hbbs nao muda) - so passa a exigir a assinatura.

use sodiumoxide::crypto::sign;

const DOMINIO: &[u8] = b"sconnect-registro-v1";

/// Bytes assinados: dominio + cada campo com tamanho na frente (sem ambiguidade).
pub fn mensagem(id: &str, uuid: &[u8], pk: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMINIO.len() + 12 + id.len() + uuid.len() + pk.len());
    m.extend_from_slice(DOMINIO);
    for campo in [id.as_bytes(), uuid, pk] {
        m.extend_from_slice(&(campo.len() as u32).to_le_bytes());
        m.extend_from_slice(campo);
    }
    m
}

/// `sk` = chave secreta de `Config::get_key_pair().0` (64 bytes). Vazio se invalida.
pub fn assinar(sk: &[u8], id: &str, uuid: &[u8], pk: &[u8]) -> Vec<u8> {
    match sign::SecretKey::from_slice(sk) {
        Some(sk) => sign::sign_detached(&mensagem(id, uuid, pk), &sk).to_bytes().to_vec(),
        None => Vec::new(),
    }
}

/// Confere a assinatura com a `pk` que veio no proprio registro.
pub fn conferir(id: &str, uuid: &[u8], pk: &[u8], assinatura: &[u8]) -> Result<(), &'static str> {
    if assinatura.is_empty() {
        return Err("registro sem assinatura (agente antigo)");
    }
    let pk_ = sign::PublicKey::from_slice(pk).ok_or("chave publica invalida")?;
    let sig = sign::Signature::from_bytes(assinatura).map_err(|_| "assinatura com tamanho invalido")?;
    if sign::verify_detached(&sig, &mensagem(id, uuid, pk), &pk_) {
        Ok(())
    } else {
        Err("assinatura do registro nao confere")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn par() -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) = sign::gen_keypair();
        (pk.0.to_vec(), sk.0.to_vec())
    }

    #[test]
    fn assinado_pela_propria_chave_e_aceito() {
        let (pk, sk) = par();
        let s = assinar(&sk, "123456789", b"uuid-1", &pk);
        assert_eq!(s.len(), 64);
        assert!(conferir("123456789", b"uuid-1", &pk, &s).is_ok());
    }

    #[test]
    fn sem_assinatura_e_recusado() {
        let (pk, _) = par();
        assert!(conferir("123456789", b"uuid-1", &pk, &[]).unwrap_err().contains("agente antigo"));
    }

    #[test]
    fn qualquer_campo_trocado_e_recusado() {
        let (pk, sk) = par();
        let s = assinar(&sk, "123456789", b"uuid-1", &pk);
        assert!(conferir("123456788", b"uuid-1", &pk, &s).is_err(), "id");
        assert!(conferir("123456789", b"uuid-2", &pk, &s).is_err(), "uuid");
        let (outra_pk, _) = par();
        assert!(conferir("123456789", b"uuid-1", &outra_pk, &s).is_err(), "pk de outra maquina");
    }

    #[test]
    fn chave_publica_de_outra_maquina_sem_a_privada_dela_e_recusada() {
        // atacante conhece a pk da vitima, assina com a propria privada
        let (pk_vitima, _) = par();
        let (_, sk_atacante) = par();
        let s = assinar(&sk_atacante, "123456789", b"uuid-1", &pk_vitima);
        assert!(conferir("123456789", b"uuid-1", &pk_vitima, &s).is_err());
    }

    #[test]
    fn lixo_nao_derruba() {
        let (pk, _) = par();
        assert!(conferir("1", b"", &pk, &[1, 2, 3]).is_err());
        assert!(conferir("1", b"", &[9; 5], &[0; 64]).is_err());
        assert!(assinar(&[1, 2], "1", b"", &pk).is_empty());
    }

    #[test]
    fn campos_nao_se_confundem_pela_fronteira() {
        assert_ne!(mensagem("ab", b"c", b"pk"), mensagem("a", b"bc", b"pk"));
    }
}
