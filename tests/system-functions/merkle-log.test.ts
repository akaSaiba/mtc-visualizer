import { describe, it, expect, beforeEach } from "vitest";
import { MerkleLog, type MerkleNode } from "@/system-functions/merkle-log";

describe("MTC Visualizer - MerkleLog Core Logic", () => {
  let log: MerkleLog;

  // Generate 16 mock leaves (A-P) with deterministic hashes for predictable testing
  const createLeaf = (id: string, char: string): MerkleNode => ({
    id,
    hash: char.repeat(64),
  });

  const leaves = Array.from({ length: 16 }, (_, i) =>
    createLeaf(
      `leaf-${String.fromCharCode(65 + i)}`,
      String.fromCharCode(97 + i),
    ),
  );

  const [
    leafA,
    leafB,
    leafC,
    leafD,
    leafE,
    leafF,
    leafG,
    leafH,
    leafI,
    leafJ,
    leafK,
    leafL,
    leafM,
    leafN,
    leafO,
    leafP,
  ] = leaves;

  beforeEach(() => {
    log = new MerkleLog();
  });

  describe("Initialization & Edge Cases", () => {
    it("should handle empty log gracefully", () => {
      expect(log.levels.length).toBe(0);
      expect(log.leaves.length).toBe(0);
    });

    it("should handle adding an empty array of nodes", async () => {
      await log.addNodes([]);
      expect(log.levels.length).toBe(0);
      expect(log.leaves.length).toBe(0);
    });

    it("should build a tree with exactly 1 leaf", async () => {
      await log.addNodes([leafA]);
      expect(log.levels.length).toBe(1);
      expect(log.levels[0].length).toBe(1);
      expect(log.levels[0][0].id).toBe("leaf-A");
    });
  });

  describe("Tree Construction", () => {
    it("should build a perfect binary tree with 2 leaves", async () => {
      await log.addNodes([leafA, leafB]);
      expect(log.levels.length).toBe(2);
      expect(log.levels[1][0].id).toBe("L1-0"); // Node AB
    });

    it("should handle 3 leaves with an unpaired node", async () => {
      await log.addNodes([leafA, leafB, leafC]);
      expect(log.levels.length).toBe(3);
      expect(log.levels[1].length).toBe(2);
      expect(log.levels[1][1].hash).toBe(leafC.hash); // C is lifted
      expect(log.levels[1][1].right).toBeUndefined();
    });

    it("should handle 5 leaves correctly", async () => {
      await log.addNodes([leafA, leafB, leafC, leafD, leafE]);
      expect(log.levels.length).toBe(4);
      expect(log.levels[1].length).toBe(3);
      expect(log.levels[2].length).toBe(2);
      expect(log.levels[3].length).toBe(1);
      expect(log.levels[1][2].id).toBe("L1-2"); // Node E lifted
    });

    it("should construct sequentially identical to batch construction", async () => {
      const batchLog = new MerkleLog();
      await batchLog.addNodes([leafA, leafB, leafC, leafD]);

      await log.addNodes([leafA]);
      await log.addNodes([leafB]);
      await log.addNodes([leafC, leafD]);

      expect(log.levels.length).toBe(batchLog.levels.length);
      expect(log.levels[2][0].hash).toBe(batchLog.levels[2][0].hash);
    });

    it("should build a deep tree with 16 nodes", async () => {
      await log.addNodes(leaves);
      expect(log.levels.length).toBe(5);
      expect(log.levels[4].length).toBe(1);
      expect(log.levels[4][0].id).toBe("L4-0"); // Global root
    });
  });

  describe("Inclusion Proofs (Full)", () => {
    it("should return empty proof for 1-leaf tree", async () => {
      await log.addNodes([leafA]);
      const proof = log.getInclusionProof(leafA);
      expect(proof.length).toBe(0);
    });

    it("should return correct proof for left child in 2-leaf tree", async () => {
      await log.addNodes([leafA, leafB]);
      const proof = log.getInclusionProof(leafA);
      expect(proof.length).toBe(1);
      expect(proof[0].id).toBe("leaf-B");
    });

    it("should return correct proof for right child in 2-leaf tree", async () => {
      await log.addNodes([leafA, leafB]);
      const proof = log.getInclusionProof(leafB);
      expect(proof.length).toBe(1);
      expect(proof[0].id).toBe("leaf-A");
    });

    it("should return correct proof for unpaired node in 3-leaf tree", async () => {
      await log.addNodes([leafA, leafB, leafC]);
      const proof = log.getInclusionProof(leafC);
      expect(proof.length).toBe(1);
      expect(proof[0].id).toBe("L1-0"); // Node AB
    });

    it("should return correct proof in 7-leaf tree", async () => {
      await log.addNodes([leafA, leafB, leafC, leafD, leafE, leafF, leafG]);
      const proof = log.getInclusionProof(leafE);

      expect(proof.length).toBe(3);
      expect(proof[0].id).toBe("leaf-F");
      expect(proof[1].id).toBe("L1-3"); // Lifted Node G
      expect(proof[2].id).toBe("L2-0"); // Node ABCD
    });

    it("should return correct proof in 16-leaf tree", async () => {
      await log.addNodes(leaves);
      const proof = log.getInclusionProof(leafJ);

      expect(proof.length).toBe(4);
      expect(proof[0].id).toBe("leaf-I");
      expect(proof[1].id).toBe("L1-5"); // Node KL
      expect(proof[2].id).toBe("L2-3"); // Node MNOP
      expect(proof[3].id).toBe("L3-0"); // Node ABCDEFGH
    });
  });

  describe("Inclusion Proofs (Partial/Subtree)", () => {
    it("should stop at immediate parent", async () => {
      await log.addNodes([leafA, leafB, leafC, leafD]);
      const proof = log.getInclusionProof(leafA, log.levels[1][0]);
      expect(proof.length).toBe(1);
      expect(proof[0].id).toBe("leaf-B");
    });

    it("should stop at grandparent", async () => {
      await log.addNodes([leafA, leafB, leafC, leafD, leafE, leafF]);
      const proof = log.getInclusionProof(leafE, log.levels[2][1]);

      expect(proof.length).toBe(1);
      expect(proof[0].id).toBe("leaf-F");
    });

    it("should reject unrelated nodes", async () => {
      await log.addNodes([leafA, leafB, leafC, leafD]);
      expect(() => log.getInclusionProof(leafA, log.levels[1][1])).toThrow(
        "stopAtNode is not a valid ancestor of the targetNode",
      );
    });
  });

  describe("MTC Consistency Proofs", () => {
    describe("Legacy Consistency Proofs (start = 0)", () => {
      it("should handle 1 leaf to 2 leaves", async () => {
        const oldLog = new MerkleLog();
        await oldLog.addNodes([leafA]);

        await log.addNodes([leafA, leafB]);
        const proof = log.getSubtreeProof(0, oldLog.leaves.length);

        expect(proof.length).toBe(1);
        expect(proof[0].id).toBe("leaf-B");
      });

      it("should handle 3 leaves to 5 leaves", async () => {
        const oldLog = new MerkleLog();
        await oldLog.addNodes([leafA, leafB, leafC]);

        await log.addNodes([leafA, leafB, leafC, leafD, leafE]);
        const proof = log.getSubtreeProof(0, oldLog.leaves.length);

        expect(proof.length).toBe(4);
        expect(proof[0].id).toBe("leaf-C");
        expect(proof[1].id).toBe("leaf-D");
        expect(proof[2].id).toBe("L1-0"); // Node AB
        expect(proof[3].id).toBe("leaf-E");
      });

      it("should handle 3 leaves to 6 leaves", async () => {
        const oldLog = new MerkleLog();
        await oldLog.addNodes([leafA, leafB, leafC]);

        await log.addNodes([leafA, leafB, leafC, leafD, leafE, leafF]);
        const proof = log.getSubtreeProof(0, oldLog.leaves.length);

        expect(proof.length).toBe(4);
        expect(proof[0].id).toBe("leaf-C");
        expect(proof[1].id).toBe("leaf-D");
        expect(proof[2].id).toBe("L1-0"); // Node AB
        expect(proof[3].id).toBe("L1-2"); // Node EF
      });

      it("should handle 7 leaves to 16 leaves", async () => {
        const oldLog = new MerkleLog();
        await oldLog.addNodes(leaves.slice(0, 7));

        await log.addNodes(leaves);
        const proof = log.getSubtreeProof(0, oldLog.leaves.length);

        expect(proof.length).toBe(5);
        expect(proof[0].id).toBe("leaf-G");
        expect(proof[1].id).toBe("leaf-H");
        expect(proof[2].id).toBe("L1-2"); // Node EF
        expect(proof[3].id).toBe("L2-0"); // Node ABCD
        expect(proof[4].id).toBe("L3-1"); // Node IJKLMNOP
      });
    });

    describe("Single Inclusion Proofs (end = start + 1)", () => {
      it("should prove Leaf C (Index 2) in a 4-leaf tree", async () => {
        await log.addNodes([leafA, leafB, leafC, leafD]);

        // Target: [2, 3) -> Leaf C
        const proof = log.getSubtreeProof(2, 3);

        expect(proof.length).toBe(2);
        expect(proof[0].id).toBe("leaf-D");
        expect(proof[1].id).toBe("L1-0"); // Node AB
      });
    });

    describe("Complex MTC Subtree Proofs (Aligned Batches)", () => {
      it("should prove the intermediate CD batch in a 6-leaf tree", async () => {
        await log.addNodes([leafA, leafB, leafC, leafD, leafE, leafF]);

        // Target: [2, 4) -> Nodes C & D
        const proof = log.getSubtreeProof(2, 4);
        expect(proof.length).toBe(2);
        expect(proof[0].id).toBe("L1-0"); // Node AB
        expect(proof[1].id).toBe("L1-2"); // Node EF
      });

      it("should reject an unaligned floating batch (e.g., BCD)", async () => {
        await log.addNodes([leafA, leafB, leafC, leafD, leafE]);

        // Target: [1, 4) -> Straddles boundaries without starting at local root
        expect(() => {
          log.getSubtreeProof(1, 4);
        }).toThrowError(
          /Cannot generate a single proof for an unaligned floating batch/,
        );
      });

      it("should prove EFG in an 8-leaf tree", async () => {
        await log.addNodes([
          leafA,
          leafB,
          leafC,
          leafD,
          leafE,
          leafF,
          leafG,
          leafH,
        ]);

        // Target: [4, 7) -> Valid prefix of the right-hand subtree
        const proof = log.getSubtreeProof(4, 7);
        expect(proof.length).toBe(4);
        expect(proof[0].id).toBe("leaf-G");
        expect(proof[1].id).toBe("leaf-H");
        expect(proof[2].id).toBe("L1-2"); // Node EF
        expect(proof[3].id).toBe("L2-0"); // Node ABCD
      });

      it("should reject an unaligned batch that crosses the global center (e.g., CDE)", async () => {
        await log.addNodes([
          leafA,
          leafB,
          leafC,
          leafD,
          leafE,
          leafF,
          leafG,
          leafH,
        ]);

        // Target: [2, 5) -> Crosses k=4 boundary but starts at 2
        expect(() => {
          log.getSubtreeProof(2, 5);
        }).toThrowError(
          /Cannot generate a single proof for an unaligned floating batch/,
        );
      });

      it("should reject an unaligned batch confined within a valid subtree (e.g., FGH)", async () => {
        await log.addNodes([
          leafA,
          leafB,
          leafC,
          leafD,
          leafE,
          leafF,
          leafG,
          leafH,
        ]);

        // Target: [5, 8) -> Crosses local k=6 boundary but starts at 5
        expect(() => {
          log.getSubtreeProof(5, 8);
        }).toThrowError(
          /Cannot generate a single proof for an unaligned floating batch/,
        );
      });
    });
  });
});
