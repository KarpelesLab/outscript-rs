//! SPL Token and Token-2022 instructions for payments, the Associated Token
//! Account program, and the Memo program.
//!
//! Every token instruction takes the token program as its first argument:
//! [`token_program`] for classic SPL tokens (USDC, USDT) or
//! [`token_2022_program`] for Token-2022 mints (PYUSD, ...). The two share
//! these instructions' layouts. A token account is usually the associated
//! one, whose address depends on the token program too
//! ([`associated_token_address_with_program`]).
//!
//! The builders take a single authority that signs (no multisig). Layouts
//! follow the SPL sources:
//!
//! - token instructions: `solana-program/token`,
//!   `interface/src/instruction.rs` at commit `ba7df65`
//!   (`TokenInstruction::pack`: `Transfer` = 3, `CloseAccount` = 9,
//!   `TransferChecked` = 12, `ApproveChecked` = 13, `SyncNative` = 17;
//!   amounts are little-endian `u64`s, `decimals` a byte);
//! - the associated token account: `solana-program/associated-token-account`,
//!   `interface/src/instruction.rs` and `interface/src/address.rs` at commit
//!   `dedfeab` (`Create` = 0, `CreateIdempotent` = 1; seeds wallet, token
//!   program, mint);
//! - memos: `solana-program/memo`, `interface/src/instruction.rs` at commit
//!   `7fb3b53` (the data is the UTF-8 memo itself);
//! - program ids: the `declare_id!`s of those repositories and of
//!   `solana-program/token-2022` at commit `bb1cb31`.
//!
//! The addresses and program ids need no heap; the instruction builders need
//! `alloc`.
//!
//! ```
//! # fn main() -> Result<(), outscript::Error> {
//! use outscript::solana::{SolanaKey, token};
//!
//! let owner = SolanaKey([1; 32]);
//! let recipient = SolanaKey([2; 32]);
//! let usdc = SolanaKey::parse("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")?;
//! let program = outscript::solana::token_program();
//! let from = token::associated_token_address_with_program(owner, usdc, program)?;
//! let to = token::associated_token_address_with_program(recipient, usdc, program)?;
//! # #[cfg(feature = "alloc")] {
//! let ixs = [
//!     token::create_associated_token_account_idempotent(owner, recipient, usdc, program)?,
//!     token::transfer_checked(program, from, usdc, to, owner, 1_500_000, 6), // 1.5 USDC
//!     token::memo(b"invoice 42", &[]),
//! ];
//! # let _ = ixs;
//! # }
//! # Ok(())
//! # }
//! ```

use super::*;

well_known_key!(
    token_2022_program,
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    "The SPL Token-2022 Program address."
);
well_known_key!(
    memo_program,
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "The SPL Memo Program (v2) address."
);
well_known_key!(
    native_mint,
    "So11111111111111111111111111111111111111112",
    "The wrapped SOL (native) mint of the SPL Token Program."
);

/// Derives the Associated Token Account address of `wallet` for `mint`
/// under `token_program` ([`token_program`] or [`token_2022_program`]):
/// the program address of the seeds wallet, token program, mint, under the
/// ATA program.
pub fn associated_token_address_with_program(
    wallet: SolanaKey,
    mint: SolanaKey,
    token_program: SolanaKey,
) -> Result<SolanaKey, Error> {
    let (addr, _) = find_program_address(
        &[&wallet.0[..], &token_program.0[..], &mint.0[..]],
        ata_program(),
    )?;
    Ok(addr)
}

#[cfg(feature = "alloc")]
fn meta(pubkey: SolanaKey, is_signer: bool, is_writable: bool) -> SolanaAccountMeta {
    SolanaAccountMeta {
        pubkey,
        is_signer,
        is_writable,
    }
}

/// An instruction tag followed by a little-endian amount and, if given,
/// the decimals.
#[cfg(feature = "alloc")]
fn amount_data(tag: u8, amount: u64, decimals: Option<u8>) -> Vec<u8> {
    let mut data = Vec::with_capacity(10);
    data.push(tag);
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend(decimals);
    data
}

/// `TransferChecked`: moves `amount` (in base units) from the token account
/// `source` to `destination`, both of `mint`, which has `decimals` decimals
/// (the program rejects a mismatch). `authority` (the source's owner or
/// delegate) signs. Token-2022 mints with a transfer fee or hook need their
/// own instructions.
#[cfg(feature = "alloc")]
pub fn transfer_checked(
    token_program: SolanaKey,
    source: SolanaKey,
    mint: SolanaKey,
    destination: SolanaKey,
    authority: SolanaKey,
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    SolanaInstruction {
        program_id: token_program,
        accounts: vec![
            meta(source, false, true),
            meta(mint, false, false),
            meta(destination, false, true),
            meta(authority, true, false),
        ],
        data: amount_data(12, amount, Some(decimals)),
    }
}

/// `Transfer` (legacy, unchecked): moves `amount` from `source` to
/// `destination`, signed by `authority`. Token-2022 refuses it for mints
/// with some extensions; prefer [`transfer_checked`].
#[cfg(feature = "alloc")]
pub fn transfer(
    token_program: SolanaKey,
    source: SolanaKey,
    destination: SolanaKey,
    authority: SolanaKey,
    amount: u64,
) -> SolanaInstruction {
    SolanaInstruction {
        program_id: token_program,
        accounts: vec![
            meta(source, false, true),
            meta(destination, false, true),
            meta(authority, true, false),
        ],
        data: amount_data(3, amount, None),
    }
}

/// `ApproveChecked`: lets `delegate` move up to `amount` out of `source`
/// (of `mint`, with `decimals` decimals), signed by its `owner`.
#[cfg(feature = "alloc")]
pub fn approve_checked(
    token_program: SolanaKey,
    source: SolanaKey,
    mint: SolanaKey,
    delegate: SolanaKey,
    owner: SolanaKey,
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    SolanaInstruction {
        program_id: token_program,
        accounts: vec![
            meta(source, false, true),
            meta(mint, false, false),
            meta(delegate, false, false),
            meta(owner, true, false),
        ],
        data: amount_data(13, amount, Some(decimals)),
    }
}

/// `CloseAccount`: closes the (empty, or wrapped SOL) token `account` and
/// sends its lamports to `destination`, signed by its `owner`.
#[cfg(feature = "alloc")]
pub fn close_account(
    token_program: SolanaKey,
    account: SolanaKey,
    destination: SolanaKey,
    owner: SolanaKey,
) -> SolanaInstruction {
    SolanaInstruction {
        program_id: token_program,
        accounts: vec![
            meta(account, false, true),
            meta(destination, false, true),
            meta(owner, true, false),
        ],
        data: vec![9],
    }
}

/// `SyncNative`: sets a wrapped SOL ([`native_mint`]) token account's
/// balance to its lamports, after SOL was transferred into it.
#[cfg(feature = "alloc")]
pub fn sync_native(token_program: SolanaKey, account: SolanaKey) -> SolanaInstruction {
    SolanaInstruction {
        program_id: token_program,
        accounts: vec![meta(account, false, true)],
        data: vec![17],
    }
}

#[cfg(feature = "alloc")]
fn create_ata(
    payer: SolanaKey,
    wallet: SolanaKey,
    mint: SolanaKey,
    token_program: SolanaKey,
    tag: u8,
) -> Result<SolanaInstruction, Error> {
    let ata = associated_token_address_with_program(wallet, mint, token_program)?;
    Ok(SolanaInstruction {
        program_id: ata_program(),
        accounts: vec![
            meta(payer, true, true),
            meta(ata, false, true),
            meta(wallet, false, false),
            meta(mint, false, false),
            meta(system_program(), false, false),
            meta(token_program, false, false),
        ],
        data: vec![tag],
    })
}

/// The ATA program's `Create`: creates `wallet`'s associated token account
/// for `mint` under `token_program`, paid by `payer`. Fails on chain if the
/// account exists; see [`create_associated_token_account_idempotent`].
#[cfg(feature = "alloc")]
pub fn create_associated_token_account(
    payer: SolanaKey,
    wallet: SolanaKey,
    mint: SolanaKey,
    token_program: SolanaKey,
) -> Result<SolanaInstruction, Error> {
    create_ata(payer, wallet, mint, token_program, 0)
}

/// The ATA program's `CreateIdempotent`: as
/// [`create_associated_token_account`], but succeeds when the account
/// already exists, so a payment can always include it.
#[cfg(feature = "alloc")]
pub fn create_associated_token_account_idempotent(
    payer: SolanaKey,
    wallet: SolanaKey,
    mint: SolanaKey,
    token_program: SolanaKey,
) -> Result<SolanaInstruction, Error> {
    create_ata(payer, wallet, mint, token_program, 1)
}

/// A Memo program (v2) instruction carrying `memo` (which must be UTF-8 for
/// the program to accept it). Each of `signers` must sign the transaction;
/// with none, the memo is unsigned.
#[cfg(feature = "alloc")]
pub fn memo(memo: &[u8], signers: &[SolanaKey]) -> SolanaInstruction {
    SolanaInstruction {
        program_id: memo_program(),
        accounts: signers.iter().map(|&s| meta(s, true, false)).collect(),
        data: memo.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> SolanaKey {
        SolanaKey::parse(s).unwrap()
    }

    // Mainnet transaction 3JU1jFEup9cNirRJkwUepm7Dwko9Y5VEUqRU5T5yPRpjRdBwencn91g7UyM9PyUecj73ZnBAxSWWCnYLX3TC1Lyu
    // (slot 480684321, fetched with getTransaction): two CreateIdempotent
    // (data 01) for wallet 7vaK1E..., then CloseAccount (data 09).
    #[test]
    fn mainnet_ata_addresses() {
        let wallet = key("7vaK1ELtfW4BQtXD6zyRoYwreLPwQn1BCMNhkr2i6JAK");
        let mint = key("98jrhL7Rcat1wMn2xJqjR88KKngP1yT32QYgyn8mYV3z");
        assert_eq!(
            associated_token_address_with_program(wallet, mint, token_program()).unwrap(),
            key("GVmwSwPc9E9aDioce6K9k49NSP1L6N2AGe3CLg9tBaVa")
        );
        assert_eq!(
            associated_token_address_with_program(wallet, native_mint(), token_program()).unwrap(),
            key("HJsBDPKqQCX2f6fb8NLZvbgho6kr1rWD394JpLm2Exhq")
        );
        // Token-2022 accounts of mainnet transaction 5mqSRY... (below): the
        // owners, from getMultipleAccounts, have these as their ATAs
        let t22 = token_2022_program();
        let pyusd = key("2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo");
        assert_eq!(
            associated_token_address_with_program(
                key("fr6yQkDmWy6R6pecbUsxXaw6EvRJznZ2HsK5frQgud8"),
                pyusd,
                t22
            )
            .unwrap(),
            key("Ffeie177PRngys3SwNH44AYdT9yExm63GAmTXHdmL1k1")
        );
        assert_eq!(
            associated_token_address_with_program(
                key("5EB8W9rTmeVnYY7z71W52xfCPhTTv99aQGKjF2fAEmZN"),
                pyusd,
                t22
            )
            .unwrap(),
            key("8c4DqAxAyjmqkZmTo4oWf6y7yJcPDAvJVyQPxR9sWfrN")
        );
        // the classic helper agrees for the classic program
        assert_eq!(
            associated_token_address(wallet, mint).unwrap(),
            key("GVmwSwPc9E9aDioce6K9k49NSP1L6N2AGe3CLg9tBaVa")
        );
    }

    #[cfg(feature = "alloc")]
    fn assert_metas(ix: &SolanaInstruction, expected: &[(&str, bool, bool)]) {
        assert_eq!(ix.accounts.len(), expected.len());
        for (m, &(k, signer, writable)) in ix.accounts.iter().zip(expected) {
            assert_eq!(m.pubkey, key(k));
            assert_eq!((m.is_signer, m.is_writable), (signer, writable), "{k}");
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn mainnet_create_idempotent_and_close() {
        // same transaction as mainnet_ata_addresses
        let wallet = key("7vaK1ELtfW4BQtXD6zyRoYwreLPwQn1BCMNhkr2i6JAK");
        let ix = create_associated_token_account_idempotent(
            wallet,
            wallet,
            key("98jrhL7Rcat1wMn2xJqjR88KKngP1yT32QYgyn8mYV3z"),
            token_program(),
        )
        .unwrap();
        assert_eq!(ix.program_id, ata_program());
        assert_eq!(ix.data, [0x01]);
        // the wallet is payer too: in the transaction it is a writable
        // signer in both places, here only as payer
        assert_metas(
            &ix,
            &[
                ("7vaK1ELtfW4BQtXD6zyRoYwreLPwQn1BCMNhkr2i6JAK", true, true),
                ("GVmwSwPc9E9aDioce6K9k49NSP1L6N2AGe3CLg9tBaVa", false, true),
                ("7vaK1ELtfW4BQtXD6zyRoYwreLPwQn1BCMNhkr2i6JAK", false, false),
                ("98jrhL7Rcat1wMn2xJqjR88KKngP1yT32QYgyn8mYV3z", false, false),
                ("11111111111111111111111111111111", false, false),
                ("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", false, false),
            ],
        );
        let ix = close_account(
            token_program(),
            key("HJsBDPKqQCX2f6fb8NLZvbgho6kr1rWD394JpLm2Exhq"),
            wallet,
            wallet,
        );
        assert_eq!(ix.data, [0x09]);
        assert_metas(
            &ix,
            &[
                ("HJsBDPKqQCX2f6fb8NLZvbgho6kr1rWD394JpLm2Exhq", false, true),
                ("7vaK1ELtfW4BQtXD6zyRoYwreLPwQn1BCMNhkr2i6JAK", false, true),
                ("7vaK1ELtfW4BQtXD6zyRoYwreLPwQn1BCMNhkr2i6JAK", true, false),
            ],
        );
        assert_eq!(
            create_associated_token_account(wallet, wallet, native_mint(), token_program())
                .unwrap()
                .data,
            [0x00]
        );
    }

    // Mainnet transaction 3UZjynxdTiTJKBbz4JgnF7Y94ph2Y6Uh98NNBNj3zZY8FxwKZuUAompZ8a6Hjtz7xWc2bXzZe29M4uWcJJo6LLGq
    // (slot 480684312): CreateIdempotent of a wSOL account, SyncNative
    // (data 11) on it, ..., CloseAccount.
    #[cfg(feature = "alloc")]
    #[test]
    fn mainnet_sync_native() {
        let wallet = key("2EY5qvTVoXBCUgRQ1cnz6fEKKjGMUhFiPPrBQuEPww2K");
        let wsol = key("2bXy9gzU7F1e7WamNncui7s9Apz5pJ8gCzx5hESBjqhP");
        assert_eq!(
            associated_token_address_with_program(wallet, native_mint(), token_program()).unwrap(),
            wsol
        );
        let ix = sync_native(token_program(), wsol);
        assert_eq!(ix.program_id, token_program());
        assert_eq!(ix.data, [0x11]);
        assert_metas(
            &ix,
            &[("2bXy9gzU7F1e7WamNncui7s9Apz5pJ8gCzx5hESBjqhP", false, true)],
        );
    }

    // Mainnet transaction 5mqSRY6mVvVDjPeEGX2ZYwJ4jRbHcSj1kZg4389tt7wchiNNVnLzWXVcPZbifjQNUMUToCXgUnPdr91GimuXQKgx
    // (slot 480684532): a Memo v2 instruction, then a Token-2022
    // TransferChecked of 25 PYUSD (data 0c 40787d0100000000 06).
    #[cfg(feature = "alloc")]
    #[test]
    fn mainnet_token_2022_transfer_checked_with_memo() {
        let pyusd = key("2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo");
        let owner = key("fr6yQkDmWy6R6pecbUsxXaw6EvRJznZ2HsK5frQgud8");
        let ix = transfer_checked(
            token_2022_program(),
            key("Ffeie177PRngys3SwNH44AYdT9yExm63GAmTXHdmL1k1"),
            pyusd,
            key("8c4DqAxAyjmqkZmTo4oWf6y7yJcPDAvJVyQPxR9sWfrN"),
            owner,
            25_000_000,
            6,
        );
        assert_eq!(
            ix.program_id,
            key("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
        );
        assert_eq!(ix.data, [0x0c, 0x40, 0x78, 0x7d, 0x01, 0, 0, 0, 0, 0x06]);
        assert_metas(
            &ix,
            &[
                ("Ffeie177PRngys3SwNH44AYdT9yExm63GAmTXHdmL1k1", false, true),
                ("2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", false, false),
                ("8c4DqAxAyjmqkZmTo4oWf6y7yJcPDAvJVyQPxR9sWfrN", false, true),
                // the fee payer too, hence writable in the transaction
                ("fr6yQkDmWy6R6pecbUsxXaw6EvRJznZ2HsK5frQgud8", true, false),
            ],
        );
        let m = memo(b"4cd4981d-ba62-5180-a2ae-e4b1ab1705f0", &[]);
        assert_eq!(
            m.program_id,
            key("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
        );
        assert!(m.accounts.is_empty());
        assert_eq!(m.data, b"4cd4981d-ba62-5180-a2ae-e4b1ab1705f0");
        let signed = memo(b"x", &[owner]);
        assert_metas(
            &signed,
            &[("fr6yQkDmWy6R6pecbUsxXaw6EvRJznZ2HsK5frQgud8", true, false)],
        );
    }

    // Layouts from the SPL sources (no mainnet sample here).
    #[cfg(feature = "alloc")]
    #[test]
    fn transfer_and_approve_layouts() {
        let (a, b, c, d) = (
            SolanaKey([1; 32]),
            SolanaKey([2; 32]),
            SolanaKey([3; 32]),
            SolanaKey([4; 32]),
        );
        let ix = transfer(token_program(), a, b, c, 0x0102_0304_0506_0708);
        assert_eq!(ix.data, [3, 8, 7, 6, 5, 4, 3, 2, 1]);
        let flags: Vec<_> = ix
            .accounts
            .iter()
            .map(|m| (m.pubkey, m.is_signer, m.is_writable))
            .collect();
        assert_eq!(
            flags,
            [(a, false, true), (b, false, true), (c, true, false)]
        );
        // the same bytes as the older spl_transfer_instruction
        assert_eq!(
            ix.data,
            spl_transfer_instruction(a, b, c, 0x0102_0304_0506_0708).data
        );

        let ix = approve_checked(token_2022_program(), a, b, c, d, 5, 9);
        assert_eq!(ix.data, [13, 5, 0, 0, 0, 0, 0, 0, 0, 9]);
        let flags: Vec<_> = ix
            .accounts
            .iter()
            .map(|m| (m.pubkey, m.is_signer, m.is_writable))
            .collect();
        assert_eq!(
            flags,
            [
                (a, false, true),
                (b, false, false),
                (c, false, false),
                (d, true, false)
            ]
        );
    }

    #[test]
    fn token_2022_ata_differs() {
        let wallet = SolanaKey([9; 32]);
        let mint = SolanaKey([8; 32]);
        assert_ne!(
            associated_token_address_with_program(wallet, mint, token_program()).unwrap(),
            associated_token_address_with_program(wallet, mint, token_2022_program()).unwrap()
        );
    }
}
