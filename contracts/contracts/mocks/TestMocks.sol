// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/**
 * @title LocalPrecompileShim
 * @notice LOCAL HARDHAT TEST HARNESS ONLY. NEVER DEPLOYED TO TESTNET OR MAINNET.
 *         Simulates X Layer precompiles 0x786C...0100 (5293B) and 0x786C...0101 (7920B)
 *         by verifying exact calldata length and registered real noble post-quantum
 *         verified payload hashes, plus deterministic fault injection for Section 16.1.
 */
contract LocalPrecompileShim {
    // Slot 0: expected calldata length (5293 for ML-DSA-65, 7920 for SLH-DSA-128s)
    // Slot 1: faultMode (0 = normal, 1 = revert, 2 = empty return, 3 = value 2, 4 = short garbage)
    // Mapping at slot 2: keccak256(calldata) => bool valid

    fallback() external {
        uint256 expectedLen;
        uint256 faultMode;
        assembly {
            expectedLen := sload(0)
            faultMode := sload(1)
        }

        if (faultMode == 1) {
            revert("PrecompileFaultRevert");
        }
        if (faultMode == 2) {
            assembly {
                return(0, 0)
            }
        }
        if (faultMode == 3) {
            assembly {
                mstore(0, 2)
                return(0, 32)
            }
        }
        if (faultMode == 4) {
            assembly {
                mstore(0, 0xdeadbeef)
                return(0, 16)
            }
        }

        if (msg.data.length != expectedLen) {
            assembly {
                mstore(0, 0)
                return(0, 32)
            }
        }

        bytes32 payloadHash = keccak256(msg.data);
        uint256 isValid;
        assembly {
            mstore(0, payloadHash)
            mstore(32, 2)
            let slot := keccak256(0, 64)
            isValid := sload(slot)
        }

        assembly {
            mstore(0, isValid)
            return(0, 32)
        }
    }
}

contract StandardERC20 {
    string public name;
    string public symbol;
    uint8 public immutable decimals;
    mapping(address => uint256) public balanceOf;

    constructor(string memory _name, string memory _symbol, uint8 _decimals) {
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "InsufficientBalance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract NoReturnERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "InsufficientBalance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

contract FalseReturnERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}

contract RevertingERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address, uint256) external pure returns (bool) {
        revert("ForcedTransferRevert");
    }
}

contract FeeOnTransferERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "InsufficientBalance");
        uint256 fee = amount / 50; // 2% fee
        if (fee == 0 && amount > 0) fee = 1;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += (amount - fee);
        return true;
    }
}

contract RebasingERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "InsufficientBalance");
        balanceOf[msg.sender] -= amount;
        // Rebase skew: recipient gains 1 extra unit
        balanceOf[to] += (amount + 1);
        return true;
    }
}

contract ReentrantERC20 {
    mapping(address => uint256) public balanceOf;
    address public attackTarget;
    bytes public attackCalldata;
    bool public reentrancySucceeded;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function configureAttack(address _target, bytes calldata _data) external {
        attackTarget = _target;
        attackCalldata = _data;
        reentrancySucceeded = false;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "InsufficientBalance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        if (attackTarget != address(0)) {
            (bool ok, ) = attackTarget.call(attackCalldata);
            reentrancySucceeded = ok;
            if (ok) {
                return true;
            }
            // Bubble failure if test expects revert, or keep reentrancySucceeded=false to inspect
            revert("ReentrancyBlockedAsExpected");
        }
        return true;
    }
}

contract ReentrantNativeReceiver {
    address public attackTarget;
    bytes public attackCalldata;
    bool public attempted;
    bool public reentrancySucceeded;

    function configureAttack(address _target, bytes calldata _data) external {
        attackTarget = _target;
        attackCalldata = _data;
        attempted = false;
        reentrancySucceeded = false;
    }

    receive() external payable {
        if (!attempted && attackTarget != address(0)) {
            attempted = true;
            (bool ok, ) = attackTarget.call(attackCalldata);
            reentrancySucceeded = ok;
        }
    }
}

contract RejectingNativeReceiver {
    receive() external payable {
        revert("NativeRejected");
    }
}

contract MockOwnableProtocol {
    address private _owner;
    bool public paused;
    uint256 public feeBps;
    uint256 public criticalActionCount;

    error OnlyOwner();
    error ZeroOwner();

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    constructor(address initialOwner) {
        if (initialOwner == address(0)) revert ZeroOwner();
        _owner = initialOwner;
    }

    modifier onlyOwner() {
        if (msg.sender != _owner) revert OnlyOwner();
        _;
    }

    function owner() external view returns (address) {
        return _owner;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroOwner();
        address prev = _owner;
        _owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }

    function pause() external onlyOwner {
        paused = true;
    }

    function unpause() external onlyOwner {
        paused = false;
    }

    function setFee(uint256 newFeeBps) external onlyOwner {
        feeBps = newFeeBps;
    }

    function unallowlistedAdminAction() external onlyOwner {
        criticalActionCount += 1;
    }
}

contract NoOwnerContract {
    uint256 public constant VERSION = 1;
}

contract RevertingOwnerContract {
    function owner() external pure returns (address) {
        revert("OwnerGetterReverted");
    }
}

contract LyingOwnerContract {
    address public fakeOwner;
    bool public returnMalformed;

    constructor(address _fakeOwner) {
        fakeOwner = _fakeOwner;
    }

    function setFakeOwner(address _next) external {
        fakeOwner = _next;
    }

    function setReturnMalformed(bool _flag) external {
        returnMalformed = _flag;
    }

    fallback() external {
        if (returnMalformed) {
            assembly {
                mstore(0, 0x1234)
                return(0, 16)
            }
        }
        address out = fakeOwner;
        assembly {
            mstore(0, out)
            return(0, 32)
        }
    }
}
