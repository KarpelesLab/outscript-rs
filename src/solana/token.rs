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
//! The plain builders take a single authority that signs; the `_multisig`
//! ones take an SPL multisig account as the authority, which does not sign,
//! followed by the keys of its members that do (at most [`MAX_SIGNERS`]: as
//! many as its threshold asks). Layouts follow the SPL sources:
//!
//! - token instructions: `solana-program/token`,
//!   `interface/src/instruction.rs` at commit `ba7df65`
//!   (`TokenInstruction::pack`: `Transfer` = 3, `CloseAccount` = 9,
//!   `TransferChecked` = 12, `ApproveChecked` = 13, `SyncNative` = 17;
//!   amounts are little-endian `u64`s, `decimals` a byte; a multisig
//!   authority is `new_readonly(authority, signers.is_empty())` followed by
//!   each signer as `new_readonly(signer, true)`);
//! - Token-2022's transfer fee extension: `solana-program/token-2022`,
//!   `interface/src/extension/transfer_fee/instruction.rs` and `mod.rs` at
//!   commit `bb1cb31` (`TransferFeeExtension` = 26, then
//!   `TransferCheckedWithFee` = 1, amount, decimals, fee; the fee
//!   arithmetic of `TransferFee::calculate_fee` and
//!   `calculate_pre_fee_amount`);
//! - transfer hooks: `solana-program/transfer-hook`, `interface/src/lib.rs`
//!   and `interface/src/offchain.rs` at commit `c45500c` (the
//!   `extra-account-metas` validation account, and the accounts
//!   `add_extra_account_metas_for_execute` appends);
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
/// delegate) signs. For Token-2022 mints with a transfer fee, see
/// [`transfer_checked_with_fee`]; with a transfer hook,
/// [`add_transfer_hook_accounts`].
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

/// The most signers an SPL multisig account has (`MAX_SIGNERS` of the SPL
/// Token sources), hence the most a `_multisig` builder should be given.
pub const MAX_SIGNERS: usize = 11;

/// Pushes an authority: a signer alone, or a multisig account (not a
/// signer) followed by its signing members.
#[cfg(feature = "alloc")]
fn push_authority(
    accounts: &mut Vec<SolanaAccountMeta>,
    authority: SolanaKey,
    signers: &[SolanaKey],
) {
    accounts.push(meta(authority, signers.is_empty(), false));
    accounts.extend(signers.iter().map(|&s| meta(s, true, false)));
}

/// [`transfer_checked`] with an SPL multisig `authority`, signed by
/// `signers` (its members; with none, `authority` signs alone and this is
/// [`transfer_checked`]).
#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub fn transfer_checked_multisig(
    token_program: SolanaKey,
    source: SolanaKey,
    mint: SolanaKey,
    destination: SolanaKey,
    authority: SolanaKey,
    signers: &[SolanaKey],
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    let mut accounts = vec![
        meta(source, false, true),
        meta(mint, false, false),
        meta(destination, false, true),
    ];
    push_authority(&mut accounts, authority, signers);
    SolanaInstruction {
        program_id: token_program,
        accounts,
        data: amount_data(12, amount, Some(decimals)),
    }
}

/// [`transfer`] with an SPL multisig `authority`, signed by `signers`.
#[cfg(feature = "alloc")]
pub fn transfer_multisig(
    token_program: SolanaKey,
    source: SolanaKey,
    destination: SolanaKey,
    authority: SolanaKey,
    signers: &[SolanaKey],
    amount: u64,
) -> SolanaInstruction {
    let mut accounts = vec![meta(source, false, true), meta(destination, false, true)];
    push_authority(&mut accounts, authority, signers);
    SolanaInstruction {
        program_id: token_program,
        accounts,
        data: amount_data(3, amount, None),
    }
}

/// [`approve_checked`] with an SPL multisig `owner`, signed by `signers`.
#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub fn approve_checked_multisig(
    token_program: SolanaKey,
    source: SolanaKey,
    mint: SolanaKey,
    delegate: SolanaKey,
    owner: SolanaKey,
    signers: &[SolanaKey],
    amount: u64,
    decimals: u8,
) -> SolanaInstruction {
    let mut accounts = vec![
        meta(source, false, true),
        meta(mint, false, false),
        meta(delegate, false, false),
    ];
    push_authority(&mut accounts, owner, signers);
    SolanaInstruction {
        program_id: token_program,
        accounts,
        data: amount_data(13, amount, Some(decimals)),
    }
}

/// [`close_account`] with an SPL multisig `owner`, signed by `signers`.
#[cfg(feature = "alloc")]
pub fn close_account_multisig(
    token_program: SolanaKey,
    account: SolanaKey,
    destination: SolanaKey,
    owner: SolanaKey,
    signers: &[SolanaKey],
) -> SolanaInstruction {
    let mut accounts = vec![meta(account, false, true), meta(destination, false, true)];
    push_authority(&mut accounts, owner, signers);
    SolanaInstruction {
        program_id: token_program,
        accounts,
        data: vec![9],
    }
}

/// The most a transfer fee may be, in basis points: 100%.
pub const MAX_FEE_BASIS_POINTS: u16 = 10_000;

/// The fee Token-2022 withholds from a transfer of `amount` out of a mint
/// whose transfer fee (for the current epoch: the mint's
/// `TransferFeeConfig` has an older and a newer one) is `basis_points`
/// hundredths of a percent, rounded up, capped at `maximum_fee`. That is
/// the `fee` `transfer_checked_with_fee` must state; the recipient gets
/// `amount - fee`. `None` above [`MAX_FEE_BASIS_POINTS`].
pub fn transfer_fee(amount: u64, basis_points: u16, maximum_fee: u64) -> Option<u64> {
    if basis_points > MAX_FEE_BASIS_POINTS {
        return None;
    }
    if basis_points == 0 || amount == 0 {
        return Some(0);
    }
    let raw = (u128::from(amount) * u128::from(basis_points)).div_ceil(10_000);
    // at most amount, which fits
    Some(u64::try_from(raw).ok()?.min(maximum_fee))
}

/// The smallest amount to transfer for the recipient to get `net` after
/// the [`transfer_fee`] of `basis_points` capped at `maximum_fee`: `None`
/// when it overflows a `u64`, or above [`MAX_FEE_BASIS_POINTS`].
pub fn transfer_fee_gross_amount(net: u64, basis_points: u16, maximum_fee: u64) -> Option<u64> {
    match (basis_points, net) {
        (b, _) if b > MAX_FEE_BASIS_POINTS => None,
        (0, _) => Some(net),
        (_, 0) => Some(0),
        (MAX_FEE_BASIS_POINTS, _) => maximum_fee.checked_add(net),
        _ => {
            let raw = (u128::from(net) * 10_000).div_ceil(u128::from(10_000 - basis_points));
            if raw - u128::from(net) >= u128::from(maximum_fee) {
                net.checked_add(maximum_fee)
            } else {
                u64::try_from(raw).ok()
            }
        }
    }
}

/// Token-2022's `TransferCheckedWithFee` (transfer fee extension): as
/// [`transfer_checked`], also stating the `fee` the mint withholds
/// ([`transfer_fee`]; the program fails if it differs, and accepts 0 for
/// a mint without a fee). `authority` signs, or with `signers` it is a
/// multisig account they sign for.
#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub fn transfer_checked_with_fee(
    source: SolanaKey,
    mint: SolanaKey,
    destination: SolanaKey,
    authority: SolanaKey,
    signers: &[SolanaKey],
    amount: u64,
    decimals: u8,
    fee: u64,
) -> SolanaInstruction {
    let mut accounts = vec![
        meta(source, false, true),
        meta(mint, false, false),
        meta(destination, false, true),
    ];
    push_authority(&mut accounts, authority, signers);
    let mut data = Vec::with_capacity(19);
    data.extend_from_slice(&[26, 1]);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    data.extend_from_slice(&fee.to_le_bytes());
    SolanaInstruction {
        program_id: token_2022_program(),
        accounts,
        data,
    }
}

/// The transfer hook validation account of `mint` under the hook program
/// `hook_program` (the mint's `TransferHook` extension names it): the
/// program address of the seeds `extra-account-metas`, mint. It holds the
/// list of extra accounts the hook needs.
pub fn extra_account_metas_address(
    mint: SolanaKey,
    hook_program: SolanaKey,
) -> Result<SolanaKey, Error> {
    Ok(find_program_address(&[b"extra-account-metas", &mint.0[..]], hook_program)?.0)
}

/// Appends to a Token-2022 transfer to a mint with a transfer hook the
/// accounts the hook needs, as the reference client does: `extra` (the
/// accounts the validation account lists, resolved by the caller: this
/// crate does not read account data), then the hook program, then the
/// validation account ([`extra_account_metas_address`]), all read-only
/// but `extra`'s own flags. Without a validation account on chain (`extra`
/// `None`), only the hook program is added.
#[cfg(feature = "alloc")]
pub fn add_transfer_hook_accounts(
    ix: &mut SolanaInstruction,
    mint: SolanaKey,
    hook_program: SolanaKey,
    extra: Option<&[SolanaAccountMeta]>,
) -> Result<(), Error> {
    let Some(extra) = extra else {
        ix.accounts.push(meta(hook_program, false, false));
        return Ok(());
    };
    let validation = extra_account_metas_address(mint, hook_program)?;
    ix.accounts.extend_from_slice(extra);
    ix.accounts.push(meta(hook_program, false, false));
    ix.accounts.push(meta(validation, false, false));
    Ok(())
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

    // Layouts from the SPL sources (`Transfer` is also checked against a
    // mainnet one in `mainnet_token_instructions`; no mainnet
    // `ApproveChecked` was found).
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

    /// The multisig layout of the SPL builders (`transfer`,
    /// `transfer_checked`, `approve_checked`, `close_account` of
    /// `interface/src/instruction.rs` at `ba7df65`): the authority read-only
    /// and a signer only without signers, then each signer read-only.
    /// An instruction as comparable parts.
    #[cfg(feature = "alloc")]
    fn parts(ix: &SolanaInstruction) -> (SolanaKey, Vec<(SolanaKey, bool, bool)>, Vec<u8>) {
        let metas = ix
            .accounts
            .iter()
            .map(|m| (m.pubkey, m.is_signer, m.is_writable))
            .collect();
        (ix.program_id, metas, ix.data.clone())
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn multisig_layouts() {
        let k = |b: u8| SolanaKey([b; 32]);
        let (src, mint, dst, ms) = (k(1), k(2), k(3), k(4));
        let signers = [k(5), k(6)];
        let tail = |ix: &SolanaInstruction, n: usize| -> Vec<(SolanaKey, bool, bool)> {
            ix.accounts[n..]
                .iter()
                .map(|m| (m.pubkey, m.is_signer, m.is_writable))
                .collect()
        };
        let expected = [(ms, false, false), (k(5), true, false), (k(6), true, false)];

        let ix = transfer_checked_multisig(token_program(), src, mint, dst, ms, &signers, 7, 6);
        assert_eq!(
            ix.data,
            transfer_checked(token_program(), src, mint, dst, ms, 7, 6).data
        );
        assert_eq!(tail(&ix, 3), expected);
        // no signers: the plain builder
        assert_eq!(
            parts(&transfer_checked_multisig(
                token_program(),
                src,
                mint,
                dst,
                ms,
                &[],
                7,
                6
            )),
            parts(&transfer_checked(token_program(), src, mint, dst, ms, 7, 6))
        );
        let ix = transfer_multisig(token_program(), src, dst, ms, &signers, 7);
        assert_eq!(ix.data, transfer(token_program(), src, dst, ms, 7).data);
        assert_eq!(tail(&ix, 2), expected);
        let ix = approve_checked_multisig(token_2022_program(), src, mint, dst, ms, &signers, 7, 6);
        assert_eq!(
            ix.data,
            approve_checked(token_2022_program(), src, mint, dst, ms, 7, 6).data
        );
        assert_eq!(tail(&ix, 3), expected);
        let ix = close_account_multisig(token_program(), src, dst, ms, &signers);
        assert_eq!(ix.data, [9]);
        assert_eq!(tail(&ix, 2), expected);
        assert_eq!(
            parts(&close_account_multisig(token_program(), src, dst, ms, &[])),
            parts(&close_account(token_program(), src, dst, ms))
        );
    }

    // Mainnet transaction pvjDBRqL4JRSc6bXg3xsMuqkYqjoJLzcg4UaUZcbNFj1PFnhzgyDk49sggr7nadP6K1c4Fs6eZc8D9FyS2ZoawT
    // (slot 480711687, fetched with getTransaction from
    // api.mainnet-beta.solana.com on 2026-12-13): a TransferChecked
    // (data hmUvFr8nDRsYT) whose authority FUBXX... is an SPL multisig
    // account (getAccountInfo: 1 of 11 signers, DpUk... among them), signed
    // by DpUk...; in the transaction FUBXX... is read-only and not a
    // signer, DpUk... a signer.
    #[cfg(feature = "alloc")]
    #[test]
    fn mainnet_multisig_transfer_checked() {
        let multisig = key("FUBXXkjnd2eSjUpZnpWTxtutncmPgpM3dJk24ECYCixh");
        let signer = key("DpUkZrcPkGHcDDEKhSSsPv6UsYfsnGFX1z1AYyJef152");
        let ix = transfer_checked_multisig(
            token_program(),
            key("HY2Zh4nCZh6aE1uFfQp792qsHiKjbBXwtMfj6qti3t7F"),
            key("3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh"),
            key("BXx33Kk5jmJZpmf6WujXgitAdVsBAoLheyZ7FzwzC71a"),
            multisig,
            &[signer],
            49_794,
            8,
        );
        assert_eq!(ix.data, crate::base58::decode("hmUvFr8nDRsYT").unwrap());
        assert_metas(
            &ix,
            &[
                ("HY2Zh4nCZh6aE1uFfQp792qsHiKjbBXwtMfj6qti3t7F", false, true),
                ("3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh", false, false),
                ("BXx33Kk5jmJZpmf6WujXgitAdVsBAoLheyZ7FzwzC71a", false, true),
                ("FUBXXkjnd2eSjUpZnpWTxtutncmPgpM3dJk24ECYCixh", false, false),
                // the fee payer too, hence writable in the transaction
                ("DpUkZrcPkGHcDDEKhSSsPv6UsYfsnGFX1z1AYyJef152", true, false),
            ],
        );
    }

    /// Real mainnet transactions (`testdata/solana_token_mainnet.json`, see
    /// its `_source`): each round-trips byte for byte, its id is its first
    /// signature, every signature verifies, its accounts (with their signer
    /// and writable flags) are the node's, and each token instruction is
    /// what the builder makes from the node's parsed fields. A transfer fee
    /// is the mint's `TransferFeeConfig` (the one of the transaction's
    /// epoch) applied to the amount.
    #[cfg(feature = "alloc")]
    #[test]
    fn mainnet_token_instructions() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/solana_token_mainnet.json")).unwrap();
        let st = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
        let mut kinds = Vec::new();
        for t in v["transactions"].as_array().unwrap() {
            let sig = st(&t["signature"]);
            let raw = crate::base64::decode(&st(&t["transaction"])).unwrap();
            let tx = SolanaTx::from_bytes(&raw).unwrap();
            assert_eq!(tx.to_bytes().unwrap(), raw, "{sig}");
            assert_eq!(crate::base58::encode(&tx.hash().unwrap()), sig);
            tx.verify().unwrap();
            let mut bad = tx.clone();
            bad.signatures[0][5] ^= 1;
            assert_eq!(bad.verify(), Err(Error::SignatureVerification(0)));

            // the accounts: the static keys (flags from the header), then
            // those loaded from lookup tables, writable first
            let (header, keys, ixs) = match &tx.message_v0 {
                Some(m) => (m.header, m.account_keys.clone(), m.instructions.clone()),
                None => {
                    assert_eq!(t["version"], "legacy");
                    let m = &tx.message;
                    (m.header, m.account_keys.clone(), m.instructions.clone())
                }
            };
            let signers = header.num_required_signatures as usize;
            let mut accounts: Vec<(SolanaKey, bool, bool)> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    let writable = if i < signers {
                        i < signers - header.num_readonly_signed as usize
                    } else {
                        i < keys.len() - header.num_readonly_unsigned as usize
                    };
                    (*k, i < signers, writable)
                })
                .collect();
            for (list, writable) in [("writable", true), ("readonly", false)] {
                for k in t["loadedAddresses"][list].as_array().unwrap() {
                    accounts.push((key(&st(k)), false, writable));
                }
            }
            let node: Vec<_> = t["accountKeys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    let flag = |f: &str| a[f].as_bool().unwrap();
                    (key(&st(&a["pubkey"])), flag("signer"), flag("writable"))
                })
                .collect();
            assert_eq!(accounts, node, "{sig}");

            for ti in t["token_instructions"].as_array().unwrap() {
                let ix = &ixs[ti["index"].as_u64().unwrap() as usize];
                let program = key(&st(&ti["programId"]));
                assert_eq!(accounts[ix.program_id_index as usize].0, program);
                let info = &ti["parsed"]["info"];
                let k = |f: &str| key(&st(&info[f]));
                let amount = |f: &str| st(&info[f]["amount"]).parse::<u64>().unwrap();
                let decimals = || info["tokenAmount"]["decimals"].as_u64().unwrap() as u8;
                let kind = st(&ti["parsed"]["type"]);
                let built = match kind.as_str() {
                    "transferCheckedWithFee" => {
                        assert_eq!(program, token_2022_program());
                        let (gross, fee) = (amount("tokenAmount"), amount("feeAmount"));
                        // the fee the mint charges at the transaction's epoch
                        let config = &v["mints"][st(&info["mint"])]["transferFeeConfig"];
                        let epoch = t["slot"].as_u64().unwrap() / 432_000;
                        let newer = &config["newerTransferFee"];
                        let rate = if epoch >= newer["epoch"].as_u64().unwrap() {
                            newer
                        } else {
                            &config["olderTransferFee"]
                        };
                        let bps = rate["transferFeeBasisPoints"].as_u64().unwrap() as u16;
                        let max = rate["maximumFee"].as_u64().unwrap();
                        assert_eq!(transfer_fee(gross, bps, max), Some(fee));
                        transfer_checked_with_fee(
                            k("source"),
                            k("mint"),
                            k("destination"),
                            k("authority"),
                            &[],
                            gross,
                            decimals(),
                            fee,
                        )
                    }
                    "transfer" => transfer(
                        program,
                        k("source"),
                        k("destination"),
                        k("authority"),
                        st(&info["amount"]).parse().unwrap(),
                    ),
                    "approveChecked" => approve_checked(
                        program,
                        k("source"),
                        k("mint"),
                        k("delegate"),
                        k("owner"),
                        amount("tokenAmount"),
                        decimals(),
                    ),
                    other => panic!("{sig}: {other}"),
                };
                assert_eq!(built.program_id, program);
                assert_eq!(built.data, ix.data, "{sig}");
                assert_eq!(built.accounts.len(), ix.account_indices.len());
                for (m, &i) in built.accounts.iter().zip(&ix.account_indices) {
                    let (pubkey, signer, writable) = accounts[i as usize];
                    assert_eq!(m.pubkey, pubkey);
                    // what the builder asks for holds (the transaction may
                    // ask for more: the fee payer is a writable signer)
                    assert!(signer || !m.is_signer, "{sig}");
                    assert!(writable || !m.is_writable, "{sig}");
                }
                kinds.push(kind);
            }
        }
        kinds.sort();
        assert_eq!(kinds, ["transfer", "transferCheckedWithFee"]);
    }

    /// `TransferCheckedWithFee`: the packing test of
    /// `interface/src/extension/transfer_fee/instruction.rs` (token-2022 at
    /// `bb1cb31`: amount 24, decimals 24, fee 23 pack as `[1, 24u64, 24,
    /// 23u64]`) after the `TransferFeeExtension` tag (26, from
    /// `interface/src/instruction.rs`), and the accounts of its
    /// `transfer_checked_with_fee`.
    #[cfg(feature = "alloc")]
    #[test]
    fn transfer_checked_with_fee_layout() {
        let k = |b: u8| SolanaKey([b; 32]);
        let ix = transfer_checked_with_fee(k(1), k(2), k(3), k(4), &[], 24, 24, 23);
        let mut expect = vec![26, 1];
        expect.extend_from_slice(&24u64.to_le_bytes());
        expect.push(24);
        expect.extend_from_slice(&23u64.to_le_bytes());
        assert_eq!(ix.data, expect);
        assert_eq!(ix.program_id, token_2022_program());
        let flags: Vec<_> = ix
            .accounts
            .iter()
            .map(|m| (m.pubkey, m.is_signer, m.is_writable))
            .collect();
        assert_eq!(
            flags,
            [
                (k(1), false, true),
                (k(2), false, false),
                (k(3), false, true),
                (k(4), true, false)
            ]
        );
        let ix = transfer_checked_with_fee(k(1), k(2), k(3), k(4), &[k(5)], 24, 24, 23);
        assert_eq!(ix.accounts.len(), 5);
        assert!(!ix.accounts[3].is_signer && ix.accounts[4].is_signer);
    }

    /// The fee arithmetic tests of `TransferFee` (token-2022 at `bb1cb31`,
    /// `interface/src/extension/transfer_fee/mod.rs`: `calculate_fee_max`,
    /// `calculate_fee_min`, `calculate_fee_zero`,
    /// `calculate_fee_exact_out_max`, `calculate_pre_fee_amount_edge_cases`,
    /// `calculate_fee_exact_out_min`; the exact-out ones as
    /// `transfer_fee(transfer_fee_gross_amount(x))`, which is what
    /// `calculate_inverse_fee` is).
    #[test]
    fn transfer_fee_arithmetic() {
        let one = 10_000u64;
        let inverse = |net: u64, bps: u16, max: u64| {
            transfer_fee(transfer_fee_gross_amount(net, bps, max)?, bps, max)
        };
        // max
        let max = 5_000;
        assert_eq!(transfer_fee(u64::MAX, 1, max), Some(max));
        assert_eq!(transfer_fee(max * one, 1, max), Some(max));
        assert_eq!(transfer_fee(max * one + 1, 1, max), Some(max));
        assert_eq!(transfer_fee(max * one - 1, 1, max), Some(max));
        // min
        assert_eq!(transfer_fee(1, 1, max), Some(1));
        assert_eq!(transfer_fee(2, 1, max), Some(1));
        assert_eq!(transfer_fee(one, 1, max), Some(1));
        assert_eq!(transfer_fee(one + 1, 1, max), Some(2));
        assert_eq!(transfer_fee(0, 1, max), Some(0));
        // zero
        for amount in [0, u64::MAX, 1, one] {
            assert_eq!(transfer_fee(amount, 0, u64::MAX), Some(0));
            assert_eq!(transfer_fee(amount, MAX_FEE_BASIS_POINTS, 0), Some(0));
        }
        // exact out, max
        assert_eq!(inverse(u64::MAX - max, 1, max), Some(max));
        assert_eq!(inverse(max * one - max, 1, max), Some(max));
        assert_eq!(inverse(max * one - max + 1, 1, max), Some(max));
        assert_eq!(inverse(max * one - max - 1, 1, max), Some(max));
        // pre-fee edge cases
        assert_eq!(
            transfer_fee_gross_amount(0, MAX_FEE_BASIS_POINTS, max),
            Some(0)
        );
        assert_eq!(
            transfer_fee_gross_amount(1, MAX_FEE_BASIS_POINTS, max),
            Some(1 + max)
        );
        assert_eq!(transfer_fee_gross_amount(1, 0, max), Some(1));
        // exact out, min
        assert_eq!(inverse(1, 1, max), Some(1));
        assert_eq!(inverse(2, 1, max), Some(1));
        assert_eq!(inverse(one - 1, 1, max), Some(1));
        assert_eq!(inverse(one, 1, max), Some(2));
        assert_eq!(inverse(0, 1, max), Some(0));
        // out of range
        assert_eq!(transfer_fee(1, MAX_FEE_BASIS_POINTS + 1, max), None);
        assert_eq!(
            transfer_fee_gross_amount(1, MAX_FEE_BASIS_POINTS + 1, max),
            None
        );
    }

    /// The transfer hook accounts, as `add_extra_account_metas_for_execute`
    /// (transfer-hook at `c45500c`, `interface/src/offchain.rs`) appends
    /// them: the extra accounts, the hook program, the validation account
    /// (seeds `extra-account-metas`, mint); only the program without a
    /// validation account.
    #[cfg(feature = "alloc")]
    #[test]
    fn transfer_hook_accounts() {
        let k = |b: u8| SolanaKey([b; 32]);
        let (mint, hook) = (k(2), k(9));
        let base = transfer_checked(token_2022_program(), k(1), mint, k(3), k(4), 5, 6);
        let mut ix = base.clone();
        add_transfer_hook_accounts(&mut ix, mint, hook, None).unwrap();
        assert_eq!(parts(&ix).1[4..], [(hook, false, false)]);
        let extra = [meta(k(7), false, true), meta(k(8), true, false)];
        let mut ix = base;
        add_transfer_hook_accounts(&mut ix, mint, hook, Some(&extra)).unwrap();
        let validation = find_program_address(&[b"extra-account-metas", &mint.0], hook)
            .unwrap()
            .0;
        assert_eq!(extra_account_metas_address(mint, hook).unwrap(), validation);
        assert_eq!(
            parts(&ix).1[4..],
            [
                (k(7), false, true),
                (k(8), true, false),
                (hook, false, false),
                (validation, false, false)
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
