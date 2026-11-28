const { expect } = require('chai');
const { ethers } = require('hardhat');
const { loadFixture, time } = require('@nomicfoundation/hardhat-toolbox/network-helpers');

const HASH = '0x' + 'ab'.repeat(32);
const HASH2 = '0x' + 'cd'.repeat(32);
const CID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';

async function deploy() {
  const [alice, bob] = await ethers.getSigners();
  const registry = await (await ethers.getContractFactory('CredifyRegistry')).deploy();
  return { registry, alice, bob };
}

describe('CredifyRegistry', () => {
  it('anchors a hash and emits Anchored with owner, cid and timestamp', async () => {
    const { registry, alice } = await loadFixture(deploy);
    const tx = await registry.connect(alice).anchor(HASH, CID);
    const block = await ethers.provider.getBlock(tx.blockNumber);
    await expect(tx).to.emit(registry, 'Anchored').withArgs(HASH, alice.address, CID, block.timestamp);
    const [owner, anchoredAt, revoked] = await registry.verify(HASH);
    expect(owner).to.equal(alice.address);
    expect(anchoredAt).to.equal(block.timestamp);
    expect(revoked).to.equal(false);
  });

  it('returns an empty record for an unknown hash', async () => {
    const { registry } = await loadFixture(deploy);
    const [owner, anchoredAt, revoked] = await registry.verify(HASH2);
    expect(owner).to.equal(ethers.ZeroAddress);
    expect(anchoredAt).to.equal(0);
    expect(revoked).to.equal(false);
  });

  it('rejects duplicates, even from a different account (first come, first served)', async () => {
    const { registry, alice, bob } = await loadFixture(deploy);
    await registry.connect(alice).anchor(HASH, CID);
    await expect(registry.connect(alice).anchor(HASH, CID)).to.be.revertedWithCustomError(registry, 'AlreadyAnchored').withArgs(HASH);
    await expect(registry.connect(bob).anchor(HASH, CID)).to.be.revertedWithCustomError(registry, 'AlreadyAnchored');
  });

  it('rejects an empty CID and an empty hash', async () => {
    const { registry } = await loadFixture(deploy);
    await expect(registry.anchor(HASH, '')).to.be.revertedWithCustomError(registry, 'EmptyCid');
    await expect(registry.anchor(ethers.ZeroHash, CID)).to.be.revertedWithCustomError(registry, 'EmptyHash');
  });

  it('lets only the owner revoke, once, and keeps the record', async () => {
    const { registry, alice, bob } = await loadFixture(deploy);
    await registry.connect(alice).anchor(HASH, CID);
    await expect(registry.connect(bob).revoke(HASH)).to.be.revertedWithCustomError(registry, 'NotOwner');
    await expect(registry.connect(alice).revoke(HASH)).to.emit(registry, 'Revoked').withArgs(HASH, alice.address);
    const [owner, anchoredAt, revoked] = await registry.verify(HASH);
    expect(owner).to.equal(alice.address);
    expect(anchoredAt).to.be.greaterThan(0);
    expect(revoked).to.equal(true);
    await expect(registry.connect(alice).revoke(HASH)).to.be.revertedWithCustomError(registry, 'AlreadyRevoked');
  });

  it('cannot revoke a hash that was never anchored', async () => {
    const { registry } = await loadFixture(deploy);
    await expect(registry.revoke(HASH2)).to.be.revertedWithCustomError(registry, 'NotAnchored');
  });

  it('records the time of anchoring, not of lookup', async () => {
    const { registry, alice } = await loadFixture(deploy);
    await registry.connect(alice).anchor(HASH, CID);
    const [, first] = await registry.verify(HASH);
    await time.increase(3600);
    const [, later] = await registry.verify(HASH);
    expect(later).to.equal(first);
  });
});
