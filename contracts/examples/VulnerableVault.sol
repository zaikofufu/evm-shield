// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title Vulnerable Vault — DO NOT DEPLOY
/// @notice This contract exists purely for evm-shield testing.
///         Every function is intentionally vulnerable.
///         If you deploy this, you deserve what happens next.

contract VulnerableVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    /// @notice Withdraw your balance. Or everyone else's. Who knows.
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // BUG: External call before state update (reentrancy)
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

        // BUG: State update after external call
        balances[msg.sender] -= amount;
    }

    /// @notice Transfer ownership. To anyone. No questions asked.
    function transferOwnership(address newOwner) external {
        // BUG: No access control
        owner = newOwner;
    }

    /// @notice Check if caller is owner. Spoiler: this doesn't work.
    function isOwner() public view returns (bool) {
        // BUG: tx.origin for auth
        return tx.origin == owner;
    }

    /// @notice Emergency withdraw. Very emergency. Much withdraw.
    function emergencyWithdraw() external {
        // BUG: tx.origin + no access control
        require(tx.origin == owner, "Not owner");
        (bool success, ) = msg.sender.call{value: address(this).balance}("");
        // BUG: Unchecked return value
    }

    /// @notice Destroy the contract. Because why not.
    function destroy() external {
        // BUG: No access control on selfdestruct
        selfdestruct(payable(msg.sender));
    }

    /// @notice Set price from oracle. Trust the oracle. Always.
    function getPrice() external view returns (uint256) {
        // BUG: Single oracle, no TWAP, easily manipulated
        // In a real contract this would call an oracle
        return 1000 * 1e18;
    }
}
