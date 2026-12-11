// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title Protocol - multi-contract sample for AuditGraph v2.
/// @notice DO NOT USE IN PRODUCTION. The attack path crosses a contract
/// boundary: HarvestRouter.harvest() (public, no modifier) calls
/// VaultCore.withdraw(), which sends ETH before updating state
/// (reentrancy). VaultCore.setFeeBps() is an unprotected state writer;
/// VaultCore.setOwner() is the guarded contrast (onlyOwner).
library FeeMath {
    function feeOf(uint256 amount, uint256 bps) internal pure returns (uint256) {
        return (amount * bps) / 10000;
    }
}

contract VaultCore {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public feeBps;

    event Deposit(address indexed user, uint256 amount);
    event Withdraw(address indexed user, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    /// @notice Vulnerable: external call BEFORE the state update.
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        uint256 fee = FeeMath.feeOf(amount, feeBps);
        (bool ok, ) = msg.sender.call{value: amount - fee}("");
        require(ok, "call failed");
        balances[msg.sender] -= amount;
        emit Withdraw(msg.sender, amount);
    }

    /// @notice Unprotected state writer - anyone can set the fee.
    function setFeeBps(uint256 bps) public {
        feeBps = bps;
    }

    /// @notice Guarded contrast: onlyOwner modifier present.
    function setOwner(address newOwner) public onlyOwner {
        owner = newOwner;
    }
}

contract HarvestRouter {
    VaultCore public core;
    address public treasury;

    constructor(address core_) {
        core = VaultCore(core_);
        treasury = msg.sender;
    }

    /// @notice Public entrypoint, no modifier - crosses into VaultCore.
    function harvest(uint256 amount) public {
        core.withdraw(amount);
    }

    /// @notice Overload of harvest(): same name, different signature.
    function harvest(address user, uint256 amount) public {
        require(user != address(0), "zero user");
        core.withdraw(amount);
    }

    /// @notice Unprotected state writer in the router.
    function setTreasury(address newTreasury) public {
        treasury = newTreasury;
    }
}
