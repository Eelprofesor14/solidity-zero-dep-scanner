from solidity_scanner import scan_solidity

VULNERABLE_CONTRACT = """
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(tx.origin == msg.sender, "no contracts");
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }
}
"""


def test_detects_reentrancy_tx_origin_unchecked_call_and_pragma():
    findings = scan_solidity(VULNERABLE_CONTRACT)
    ids = {f.rule_id for f in findings}
    assert "SWC-103" in ids
    assert "SWC-115" in ids
    assert "SWC-104" in ids
    assert "SWC-107" in ids


def test_clean_contract_has_no_critical_findings():
    safe = """
    pragma solidity 0.8.24;
    contract Safe {
        uint256 public count;
        function inc() external {
            count += 1;
        }
    }
    """
    findings = scan_solidity(safe)
    assert findings == []
