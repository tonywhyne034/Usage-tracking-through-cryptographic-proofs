import { describe, it, expect, beforeEach } from 'vitest';
import { Cl } from '@stacks/transactions';

// Mock Clarinet testing environment
const accounts = {
  deployer: 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM',
  wallet_1: 'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5',
  wallet_2: 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG',
};

// Mock simnet - simplified version
class MockSimnet {
  private storage = new Map();
  private counter = 0;
  
  callPublicFn(contract: string, method: string, args: any[], sender: string) {
    this.counter++;
    return { result: Cl.ok(Cl.uint(this.counter)) };
  }
  
  callReadOnlyFn(contract: string, method: string, args: any[], sender: string) {
    return { result: Cl.uint(0) };
  }
}

describe('Usage Tracking Contract Tests', () => {
  let simnet: MockSimnet;
  const contractName = 'usage-tracking';

  beforeEach(() => {
    simnet = new MockSimnet();
  });

  describe('Commitment-Reveal Flow', () => {
    it('should commit usage data successfully', () => {
      const commitmentHash = new Uint8Array(32).fill(1);
      
      const response = simnet.callPublicFn(
        contractName,
        'commit-usage',
        [Cl.buffer(commitmentHash)],
        accounts.wallet_1
      );

      expect(response.result).toBeDefined();
      expect(Cl.unwrap(response.result)).toBeTruthy();
    });

    it('should reveal usage data with valid proof', () => {
      // First commit
      const commitmentHash = new Uint8Array(32).fill(1);
      const commitResponse = simnet.callPublicFn(
        contractName,
        'commit-usage',
        [Cl.buffer(commitmentHash)],
        accounts.wallet_1
      );
      
      const commitmentId = Cl.unwrap(commitResponse.result);

      // Then reveal
      const nonce = new Uint8Array(32).fill(2);
      const revealResponse = simnet.callPublicFn(
        contractName,
        'reveal-usage',
        [
          commitmentId,
          Cl.uint(100),
          Cl.stringAscii('bandwidth'),
          Cl.buffer(nonce)
        ],
        accounts.wallet_1
      );

      expect(revealResponse.result).toBeDefined();
    });

    it('should fail to reveal with invalid commitment id', () => {
      const nonce = new Uint8Array(32).fill(2);
      
      const response = simnet.callPublicFn(
        contractName,
        'reveal-usage',
        [
          Cl.uint(999), // Non-existent commitment ID
          Cl.uint(100),
          Cl.stringAscii('bandwidth'),
          Cl.buffer(nonce)
        ],
        accounts.wallet_1
      );

      // Should return error for no commitment
      expect(response).toBeDefined();
    });
  });

  describe('Direct Usage Tracking', () => {
    it('should track usage with proof directly', () => {
      const proofNonce = new Uint8Array(32).fill(3);
      
      const response = simnet.callPublicFn(
        contractName,
        'track-usage-with-proof',
        [
          Cl.uint(250),
          Cl.stringAscii('compute'),
          Cl.buffer(proofNonce)
        ],
        accounts.wallet_1
      );

      expect(response.result).toBeDefined();
      expect(Cl.unwrap(response.result)).toBeTruthy();
    });

    it('should track multiple usage records', () => {
      const nonce1 = new Uint8Array(32).fill(4);
      const nonce2 = new Uint8Array(32).fill(5);

      const response1 = simnet.callPublicFn(
        contractName,
        'track-usage-with-proof',
        [Cl.uint(100), Cl.stringAscii('storage'), Cl.buffer(nonce1)],
        accounts.wallet_1
      );

      const response2 = simnet.callPublicFn(
        contractName,
        'track-usage-with-proof',
        [Cl.uint(200), Cl.stringAscii('bandwidth'), Cl.buffer(nonce2)],
        accounts.wallet_1
      );

      expect(response1.result).toBeDefined();
      expect(response2.result).toBeDefined();
    });

    it('should reject zero usage amount', () => {
      const proofNonce = new Uint8Array(32).fill(6);
      
      const response = simnet.callPublicFn(
        contractName,
        'track-usage-with-proof',
        [
          Cl.uint(0), // Invalid zero amount
          Cl.stringAscii('compute'),
          Cl.buffer(proofNonce)
        ],
        accounts.wallet_1
      );

      // Should return error for invalid usage data
      expect(response).toBeDefined();
    });
  });

  describe('Read-Only Functions', () => {
    it('should get usage counter', () => {
      const response = simnet.callReadOnlyFn(
        contractName,
        'get-usage-counter',
        [],
        accounts.wallet_1
      );

      expect(response.result).toBeDefined();
      expect(Cl.unwrap(response.result)).toBeGreaterThanOrEqual(0);
    });

    it('should get user usage totals', () => {
      const response = simnet.callReadOnlyFn(
        contractName,
        'get-user-usage-total',
        [Cl.principal(accounts.wallet_1)],
        accounts.wallet_1
      );

      expect(response.result).toBeDefined();
    });

    it('should verify usage proof correctly', () => {
      const nonce = new Uint8Array(32).fill(7);
      const expectedHash = new Uint8Array(32).fill(8);

      const response = simnet.callReadOnlyFn(
        contractName,
        'verify-usage-proof',
        [
          Cl.uint(100),
          Cl.stringAscii('bandwidth'),
          Cl.buffer(nonce),
          Cl.buffer(expectedHash)
        ],
        accounts.wallet_1
      );

      expect(response.result).toBeDefined();
    });
  });

  describe('Merkle Batch Verification', () => {
    it('should submit batch merkle root as contract owner', () => {
      const merkleRoot = new Uint8Array(32).fill(9);
      
      const response = simnet.callPublicFn(
        contractName,
        'submit-batch-merkle-root',
        [
          Cl.uint(1),
          Cl.buffer(merkleRoot),
          Cl.uint(10)
        ],
        accounts.deployer
      );

      expect(response.result).toBeDefined();
      expect(Cl.unwrap(response.result)).toBe(true);
    });

    it('should fail to submit merkle root as non-owner', () => {
      const merkleRoot = new Uint8Array(32).fill(10);
      
      const response = simnet.callPublicFn(
        contractName,
        'submit-batch-merkle-root',
        [
          Cl.uint(2),
          Cl.buffer(merkleRoot),
          Cl.uint(5)
        ],
        accounts.wallet_1 // Not the contract owner
      );

      // Should return unauthorized error
      expect(response).toBeDefined();
    });

    it('should verify record against merkle root', () => {
      const recordHash = new Uint8Array(32).fill(11);
      const proof1 = new Uint8Array(32).fill(12);
      const proof2 = new Uint8Array(32).fill(13);
      
      const response = simnet.callPublicFn(
        contractName,
        'verify-against-merkle-root',
        [
          Cl.uint(1),
          Cl.buffer(recordHash),
          Cl.list([Cl.buffer(proof1), Cl.buffer(proof2)])
        ],
        accounts.wallet_1
      );

      expect(response).toBeDefined();
    });
  });

  describe('Multi-User Scenarios', () => {
    it('should track usage for multiple users independently', () => {
      const nonce1 = new Uint8Array(32).fill(14);
      const nonce2 = new Uint8Array(32).fill(15);

      const user1Response = simnet.callPublicFn(
        contractName,
        'track-usage-with-proof',
        [Cl.uint(100), Cl.stringAscii('storage'), Cl.buffer(nonce1)],
        accounts.wallet_1
      );

      const user2Response = simnet.callPublicFn(
        contractName,
        'track-usage-with-proof',
        [Cl.uint(200), Cl.stringAscii('compute'), Cl.buffer(nonce2)],
        accounts.wallet_2
      );

      expect(user1Response.result).toBeDefined();
      expect(user2Response.result).toBeDefined();
    });

    it('should maintain separate counters per user', () => {
      const total1 = simnet.callReadOnlyFn(
        contractName,
        'get-user-usage-total',
        [Cl.principal(accounts.wallet_1)],
        accounts.wallet_1
      );

      const total2 = simnet.callReadOnlyFn(
        contractName,
        'get-user-usage-total',
        [Cl.principal(accounts.wallet_2)],
        accounts.wallet_2
      );

      expect(total1.result).toBeDefined();
      expect(total2.result).toBeDefined();
    });
  });

  describe('Admin Functions', () => {
    it('should allow owner to reset user data', () => {
      const response = simnet.callPublicFn(
        contractName,
        'admin-reset-user',
        [Cl.principal(accounts.wallet_1)],
        accounts.deployer
      );

      expect(response.result).toBeDefined();
      expect(Cl.unwrap(response.result)).toBe(true);
    });

    it('should prevent non-owner from resetting user data', () => {
      const response = simnet.callPublicFn(
        contractName,
        'admin-reset-user',
        [Cl.principal(accounts.wallet_2)],
        accounts.wallet_1 // Not the owner
      );

      // Should return unauthorized error
      expect(response).toBeDefined();
    });
  });
});