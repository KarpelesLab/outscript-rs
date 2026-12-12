//! Account permissions: `AccountPermissionUpdateContract`, which sets the
//! owner, witness and active permissions of an account (the keys that may
//! sign for it, their weights and the threshold they must reach).
//!
//! Field numbers are those of java-tron's
//! `protocol/src/main/protos/core/contract/account_contract.proto`
//! (`AccountPermissionUpdateContract`) and
//! `protocol/src/main/protos/core/Tron.proto` (`Permission`, `Key`, and
//! the contract type 46), at commit
//! `4e8389f159d0782f1ebcd9dab2fd88388c0e6fe9`.

use super::{
    Error, I32_MAX, I64_MAX, Reader, Sink, TronAddress, check_address, put_bytes, put_delimited,
    put_uint,
};

/// What a permission is for (`Permission.PermissionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum TronPermissionType {
    /// The owner permission (id 0): it may do anything, including
    /// changing the permissions.
    #[default]
    Owner,
    /// The witness permission (id 1) of a super representative: it signs
    /// blocks.
    Witness,
    /// An active permission (id 2 and up): the contracts its
    /// `operations` allow.
    Active,
}

impl TronPermissionType {
    /// The protobuf enum value.
    pub fn code(self) -> u64 {
        match self {
            TronPermissionType::Owner => 0,
            TronPermissionType::Witness => 1,
            TronPermissionType::Active => 2,
        }
    }

    /// The type of a protobuf enum value.
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            0 => TronPermissionType::Owner,
            1 => TronPermissionType::Witness,
            2 => TronPermissionType::Active,
            _ => return None,
        })
    }
}

/// A key of a permission (`Key`): an account whose signature counts
/// `weight` toward the threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TronKey {
    /// The account (its key signs).
    pub address: TronAddress,
    /// Its weight.
    pub weight: u64,
}

/// A list kept as a slice when built and as the encoded message when
/// parsed, iterated the same way.
#[derive(Clone, Copy)]
enum Repr<'a, T> {
    List(&'a [T]),
    /// A message whose items (field `field`) were checked when parsed.
    Encoded(&'a [u8], u32),
}

impl<'a, T: Copy> Repr<'a, T> {
    fn iter(self, parse: fn(&'a [u8]) -> Result<T, Error>) -> impl Iterator<Item = T> + 'a {
        let (list, encoded, want) = match self {
            Repr::List(list) => (list, &[][..], 0),
            Repr::Encoded(data, field) => (&[][..], data, field),
        };
        let mut r = Reader(encoded);
        list.iter().copied().chain(core::iter::from_fn(move || {
            while let Ok(Some((field, wire))) = r.tag() {
                if field != want {
                    r.skip(wire).ok()?;
                    continue;
                }
                return parse(r.bytes(wire).ok()?).ok();
            }
            None
        }))
    }
}

/// The keys of a [`TronPermission`]: a slice of [`TronKey`] for one that is
/// built, the encoded permission for one that was parsed. Compare and
/// iterate them the same way either way.
#[derive(Clone, Copy)]
pub struct TronKeys<'a>(Repr<'a, TronKey>);

impl<'a> TronKeys<'a> {
    /// These keys.
    pub fn new(keys: &'a [TronKey]) -> Self {
        TronKeys(Repr::List(keys))
    }

    /// The keys, in order.
    pub fn iter(&self) -> impl Iterator<Item = TronKey> + 'a {
        self.0.iter(parse_key)
    }

    /// The number of keys.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Whether there are no keys.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl PartialEq for TronKeys<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for TronKeys<'_> {}

impl core::fmt::Debug for TronKeys<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// A permission (`Permission`): who may sign for the account, and for
/// which contracts.
///
/// The network checks the rules (java-tron's
/// `AccountPermissionUpdateActuator`): ids 0 for the owner, 1 for the
/// witness and 2 and up for the actives (at most 8), at most 5 keys
/// (a proposal may raise it), each with a positive weight, no account
/// twice, a threshold no larger than the sum of the weights, and
/// `operations` 32 bytes for an active permission and empty otherwise.
/// This type does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TronPermission<'a> {
    /// What the permission is for.
    pub permission_type: TronPermissionType,
    /// Its id: 0 for the owner, 1 for the witness, 2 and up for the
    /// actives. An `int32` on the wire.
    pub id: u32,
    /// Its name (`permission_name`).
    pub name: &'a str,
    /// The total weight of the signatures a transaction needs. An `int64`
    /// on the wire.
    pub threshold: u64,
    /// `parent_id`, which the network sets to 0. An `int32` on the wire.
    pub parent_id: u32,
    /// The contracts an active permission allows: bit `t % 8` of byte
    /// `t / 8` for the contract type `t` (32 bytes). Empty otherwise.
    pub operations: &'a [u8],
    /// The keys.
    pub keys: TronKeys<'a>,
}

impl<'a> TronPermission<'a> {
    /// A permission of `permission_type` with id `id`, name `name`,
    /// threshold `threshold` and keys `keys`; no `operations` (set them
    /// for an active permission: [`active`](Self::active) does).
    pub fn new(
        permission_type: TronPermissionType,
        id: u32,
        name: &'a str,
        threshold: u64,
        keys: &'a [TronKey],
    ) -> Self {
        TronPermission {
            permission_type,
            id,
            name,
            threshold,
            parent_id: 0,
            operations: &[],
            keys: TronKeys::new(keys),
        }
    }

    /// The owner permission (id 0), named `owner` as the network's
    /// default one is.
    pub fn owner(threshold: u64, keys: &'a [TronKey]) -> Self {
        Self::new(TronPermissionType::Owner, 0, "owner", threshold, keys)
    }

    /// An active permission with id `id` (2 and up), allowing the
    /// contract types whose bits `operations` sets.
    pub fn active(
        id: u32,
        name: &'a str,
        threshold: u64,
        operations: &'a [u8; 32],
        keys: &'a [TronKey],
    ) -> Self {
        TronPermission {
            operations,
            ..Self::new(TronPermissionType::Active, id, name, threshold, keys)
        }
    }

    /// Whether `operations` allows the contract type `contract_type`.
    pub fn allows(&self, contract_type: u32) -> bool {
        let byte = usize::try_from(contract_type / 8).unwrap_or(usize::MAX);
        self.operations
            .get(byte)
            .is_some_and(|b| b >> (contract_type % 8) & 1 == 1)
    }

    /// The total weight of the keys among `signers`.
    pub fn weight_of(&self, signers: &[TronAddress]) -> u64 {
        self.keys
            .iter()
            .filter(|k| signers.contains(&k.address))
            .fold(0u64, |sum, k| sum.saturating_add(k.weight))
    }
}

/// The active permissions of a [`TronAccountPermissionUpdate`]: a slice
/// when built, the encoded contract when parsed.
#[derive(Clone, Copy)]
pub struct TronPermissions<'a>(Repr<'a, TronPermission<'a>>);

impl<'a> TronPermissions<'a> {
    /// These permissions.
    pub fn new(permissions: &'a [TronPermission<'a>]) -> Self {
        TronPermissions(Repr::List(permissions))
    }

    /// The permissions, in order.
    pub fn iter(&self) -> impl Iterator<Item = TronPermission<'a>> + 'a {
        self.0.iter(parse_permission)
    }

    /// The number of permissions.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl PartialEq for TronPermissions<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for TronPermissions<'_> {}

impl core::fmt::Debug for TronPermissions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Sets the permissions of an account (`AccountPermissionUpdateContract`),
/// replacing them all: its owner permission signs it (the network charges
/// a fee, 100 TRX at the time of writing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronAccountPermissionUpdate<'a> {
    /// The account, which signs.
    pub owner: TronAddress,
    /// The new owner permission.
    pub owner_permission: TronPermission<'a>,
    /// The new witness permission, for a super representative only.
    pub witness: Option<TronPermission<'a>>,
    /// The new active permissions (at least one).
    pub actives: TronPermissions<'a>,
}

impl TronAccountPermissionUpdate<'_> {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 46;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str =
        "type.googleapis.com/protocol.AccountPermissionUpdateContract";
}

fn write_key(s: &mut dyn Sink, key: &TronKey) {
    put_bytes(s, 1, &key.address);
    put_uint(s, 2, key.weight);
}

fn write_permission(s: &mut dyn Sink, p: &TronPermission<'_>) {
    put_uint(s, 1, p.permission_type.code());
    put_uint(s, 2, u64::from(p.id));
    put_bytes(s, 3, p.name.as_bytes());
    put_uint(s, 4, p.threshold);
    put_uint(s, 5, u64::from(p.parent_id));
    put_bytes(s, 6, p.operations);
    for key in p.keys.iter() {
        put_delimited(s, 7, false, |s| write_key(s, &key));
    }
}

/// Writes the parameter of a [`TronAccountPermissionUpdate`].
pub(super) fn write_update(s: &mut dyn Sink, c: &TronAccountPermissionUpdate<'_>) {
    put_bytes(s, 1, &c.owner);
    put_delimited(s, 2, false, |s| write_permission(s, &c.owner_permission));
    if let Some(w) = &c.witness {
        put_delimited(s, 3, false, |s| write_permission(s, w));
    }
    for p in c.actives.iter() {
        put_delimited(s, 4, false, |s| write_permission(s, &p));
    }
}

fn permission_fits(p: &TronPermission<'_>) -> bool {
    u64::from(p.id) <= I32_MAX
        && u64::from(p.parent_id) <= I32_MAX
        && p.threshold <= I64_MAX
        && p.keys.iter().all(|k| k.weight <= I64_MAX)
}

/// Whether the integers of a [`TronAccountPermissionUpdate`] are in range.
pub(super) fn update_fits(c: &TronAccountPermissionUpdate<'_>) -> bool {
    permission_fits(&c.owner_permission)
        && c.witness.as_ref().is_none_or(permission_fits)
        && c.actives.iter().all(|p| permission_fits(&p))
}

/// Checks the addresses of a [`TronAccountPermissionUpdate`].
pub(super) fn check_update_addresses(c: &TronAccountPermissionUpdate<'_>) -> Result<(), Error> {
    check_address(&c.owner)?;
    let mut keys = c
        .owner_permission
        .keys
        .iter()
        .chain(c.witness.iter().flat_map(|w| w.keys.iter()));
    keys.try_for_each(|k| check_address(&k.address))?;
    for p in c.actives.iter() {
        p.keys.iter().try_for_each(|k| check_address(&k.address))?;
    }
    Ok(())
}

fn parse_key(data: &[u8]) -> Result<TronKey, Error> {
    let mut r = Reader(data);
    let (mut address, mut weight) = (None, 0);
    while let Some((field, wire)) = r.tag()? {
        match field {
            1 => address = Some(r.address(wire)?),
            2 => weight = r.int(wire, I64_MAX)?,
            _ => return Err(Error::UnsupportedField),
        }
    }
    Ok(TronKey {
        address: address.ok_or(Error::InvalidData)?,
        weight,
    })
}

fn parse_permission(data: &[u8]) -> Result<TronPermission<'_>, Error> {
    let mut r = Reader(data);
    let mut p = TronPermission::new(TronPermissionType::Owner, 0, "", 0, &[]);
    while let Some((field, wire)) = r.tag()? {
        match field {
            1 => {
                p.permission_type = TronPermissionType::from_code(r.int(wire, I32_MAX)?)
                    .ok_or(Error::InvalidData)?
            }
            2 => p.id = r.int(wire, I32_MAX)? as u32,
            3 => p.name = core::str::from_utf8(r.bytes(wire)?).map_err(|_| Error::InvalidData)?,
            4 => p.threshold = r.int(wire, I64_MAX)?,
            5 => p.parent_id = r.int(wire, I32_MAX)? as u32,
            6 => p.operations = r.bytes(wire)?,
            7 => {
                parse_key(r.bytes(wire)?)?;
            }
            _ => return Err(Error::UnsupportedField),
        }
    }
    p.keys = TronKeys(Repr::Encoded(data, 7));
    Ok(p)
}

/// Parses the parameter of a [`TronAccountPermissionUpdate`].
pub(super) fn parse_update(parameter: &[u8]) -> Result<TronAccountPermissionUpdate<'_>, Error> {
    let mut r = Reader(parameter);
    let (mut owner, mut owner_permission, mut witness) = (None, None, None);
    while let Some((field, wire)) = r.tag()? {
        match field {
            1 => owner = Some(r.address(wire)?),
            // proto3 merges a repeated embedded message; java-tron writes
            // it once, and so must the transactions read here
            2 if owner_permission.is_none() => {
                owner_permission = Some(parse_permission(r.bytes(wire)?)?)
            }
            3 if witness.is_none() => witness = Some(parse_permission(r.bytes(wire)?)?),
            4 => {
                parse_permission(r.bytes(wire)?)?;
            }
            2 | 3 => return Err(Error::InvalidData),
            _ => return Err(Error::UnsupportedField),
        }
    }
    Ok(TronAccountPermissionUpdate {
        owner: owner.ok_or(Error::InvalidData)?,
        owner_permission: owner_permission.ok_or(Error::InvalidData)?,
        witness,
        actives: TronPermissions(Repr::Encoded(parameter, 4)),
    })
}
