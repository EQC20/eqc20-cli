// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/**
 * @title Eqc20Market
 * @notice Live on Ethereum Mainnet at 0xC735FDbd0B0452318F3f2AD30CEcB02CAFB5CBD1 (Block #26,579,308).
 *         Immutable, ownerless, non-custodial L1 atomic settlement guard for EQC-20 inscriptions.
 *         Parses canonical `data:,{"p":"eqc-20","op":"list"|"unlist"|"buy",...}` calldata directly
 *         in `fallback()` to guarantee atomic mutual exclusion on Ethereum L1:
 *           - `list`   (msg.value == 0): registers unique 128-bit orderId -> (seller, priceWei, OPEN)
 *           - `unlist` (msg.value == 0): seller marks OPEN order CANCELLED (reverts if already filled)
 *           - `buy`    (msg.value == priceWei): marks OPEN order FILLED (reverts on double-buy or
 *                      cancelled order, returning 100% of buyer ETH) and atomically splits 99% ETH
 *                      to seller + 1% protocol fee to FEE_RECIPIENT.
 */
contract Eqc20Market {
    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_OPEN = 1;
    uint8 public constant STATUS_FILLED = 2;
    uint8 public constant STATUS_CANCELLED = 3;

    uint256 public constant FEE_BPS = 100; // 1.00%
    uint256 public constant MIN_PRICE_WEI = 100;
    address public immutable FEE_RECIPIENT;

    bytes32 private constant HASH_BUY_PREFIX =
        keccak256('data:,{"p":"eqc-20","op":"buy","id":"');
    bytes32 private constant HASH_UNLIST_PREFIX =
        keccak256('data:,{"p":"eqc-20","op":"unlist","id":"');
    bytes32 private constant HASH_LIST_PREFIX =
        keccak256('data:,{"p":"eqc-20","op":"list","id":"');
    bytes32 private constant HASH_TICK_SEP = keccak256('","tick":"');
    bytes32 private constant HASH_AMT_SEP = keccak256('","amt":"');
    bytes32 private constant HASH_PRICE_SEP = keccak256('","price":"');

    // Packed into a single 32-byte storage slot (160 + 88 + 8 = 256 bits)
    struct Order {
        address seller;
        uint88 priceWei;
        uint8 status;
    }

    mapping(bytes16 => Order) private _orders;
    mapping(address => uint256) public claimableEth;

    event OrderListed(bytes16 indexed id, address indexed seller, uint256 priceWei);
    event OrderCancelled(bytes16 indexed id, address indexed seller);
    event OrderFilled(
        bytes16 indexed id,
        address indexed seller,
        address indexed buyer,
        uint256 priceWei,
        uint256 feeWei
    );
    event EthClaimed(address indexed recipient, uint256 amountWei);

    error InvalidCalldata();
    error NonZeroValue();
    error OrderIdAlreadyUsed();
    error OrderNotOpen();
    error NotOrderSeller();
    error SelfBuyForbidden();
    error PriceMismatch();
    error NothingToClaim();
    error ClaimTransferFailed();

    constructor(address feeRecipient_) {
        require(feeRecipient_ != address(0), "ZERO_FEE_RECIPIENT");
        FEE_RECIPIENT = feeRecipient_;
    }

    function getOrder(bytes16 id) external view returns (address seller, uint88 priceWei, uint8 status) {
        Order memory o = _orders[id];
        return (o.seller, o.priceWei, o.status);
    }

    function claimEth() external {
        uint256 amt = claimableEth[msg.sender];
        if (amt == 0) revert NothingToClaim();
        claimableEth[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amt}("");
        if (!ok) revert ClaimTransferFailed();
        emit EthClaimed(msg.sender, amt);
    }

    receive() external payable {
        revert InvalidCalldata();
    }

    fallback() external payable {
        bytes calldata d = msg.data;
        uint256 len = d.length;
        if (len < 71 || len > 192) revert InvalidCalldata();

        bytes1 opChar = d[26];
        if (opChar == "b") {
            _handleBuy(d);
        } else if (opChar == "u") {
            _handleUnlist(d);
        } else if (opChar == "l") {
            _handleList(d);
        } else {
            revert InvalidCalldata();
        }
    }

    function _handleBuy(bytes calldata d) private {
        if (d.length != 71) revert InvalidCalldata();
        if (keccak256(d[0:37]) != HASH_BUY_PREFIX) revert InvalidCalldata();
        if (d[69] != '"' || d[70] != "}") revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 37);
        Order memory o = _orders[id];
        if (o.status != STATUS_OPEN) revert OrderNotOpen();
        if (msg.sender == o.seller) revert SelfBuyForbidden();
        if (msg.value != uint256(o.priceWei)) revert PriceMismatch();

        _orders[id].status = STATUS_FILLED;

        uint256 fee = (msg.value * FEE_BPS) / 10_000;
        uint256 sellerPayout = msg.value - fee;

        _safePushOrEscrow(o.seller, sellerPayout);
        if (fee > 0) {
            _safePushOrEscrow(FEE_RECIPIENT, fee);
        }

        emit OrderFilled(id, o.seller, msg.sender, msg.value, fee);
    }

    function _handleUnlist(bytes calldata d) private {
        if (msg.value != 0) revert NonZeroValue();
        if (d.length != 74) revert InvalidCalldata();
        if (keccak256(d[0:40]) != HASH_UNLIST_PREFIX) revert InvalidCalldata();
        if (d[72] != '"' || d[73] != "}") revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 40);
        Order memory o = _orders[id];
        if (o.status != STATUS_OPEN) revert OrderNotOpen();
        if (o.seller != msg.sender) revert NotOrderSeller();

        _orders[id].status = STATUS_CANCELLED;
        emit OrderCancelled(id, msg.sender);
    }

    function _handleList(bytes calldata d) private {
        if (msg.value != 0) revert NonZeroValue();
        uint256 len = d.length;
        if (len < 108) revert InvalidCalldata();
        if (keccak256(d[0:38]) != HASH_LIST_PREFIX) revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 38);
        if (_orders[id].status != STATUS_NONE) revert OrderIdAlreadyUsed();

        if (keccak256(d[70:80]) != HASH_TICK_SEP) revert InvalidCalldata();

        uint256 pos = 80;
        uint256 tickLen = 0;
        while (pos < len && d[pos] != '"') {
            uint8 c = uint8(d[pos]);
            bool isUpper = (c >= 0x41 && c <= 0x5A);
            bool isDigit = (c >= 0x30 && c <= 0x39);
            if (!isUpper && !isDigit) revert InvalidCalldata();
            unchecked {
                ++pos;
                ++tickLen;
            }
            if (tickLen > 8) revert InvalidCalldata();
        }
        if (tickLen < 4) revert InvalidCalldata();

        if (pos + 9 >= len) revert InvalidCalldata();
        if (keccak256(d[pos:pos + 9]) != HASH_AMT_SEP) revert InvalidCalldata();
        pos += 9;

        (uint256 amtVal, uint256 afterAmt) = _parsePositiveDecimal(d, pos, 39, type(uint128).max);
        if (amtVal == 0) revert InvalidCalldata();
        pos = afterAmt;

        if (pos + 11 >= len) revert InvalidCalldata();
        if (keccak256(d[pos:pos + 11]) != HASH_PRICE_SEP) revert InvalidCalldata();
        pos += 11;

        (uint256 priceWei, uint256 afterPrice) = _parsePositiveDecimal(d, pos, 27, type(uint88).max);
        if (priceWei < MIN_PRICE_WEI) revert InvalidCalldata();

        if (afterPrice + 2 != len || d[afterPrice] != '"' || d[afterPrice + 1] != "}") {
            revert InvalidCalldata();
        }

        _orders[id] = Order({
            seller: msg.sender,
            priceWei: uint88(priceWei),
            status: STATUS_OPEN
        });

        emit OrderListed(id, msg.sender, priceWei);
    }

    function _parseHex16(bytes calldata d, uint256 offset) private pure returns (bytes16) {
        uint128 acc = 0;
        for (uint256 i = 0; i < 32; ) {
            uint8 c = uint8(d[offset + i]);
            uint8 nib;
            if (c >= 0x30 && c <= 0x39) {
                nib = c - 0x30;
            } else if (c >= 0x61 && c <= 0x66) {
                nib = c - 0x61 + 10;
            } else {
                revert InvalidCalldata();
            }
            acc = (acc << 4) | uint128(nib);
            unchecked {
                ++i;
            }
        }
        return bytes16(acc);
    }

    function _parsePositiveDecimal(
        bytes calldata d,
        uint256 start,
        uint256 maxDigits,
        uint256 maxVal
    ) private pure returns (uint256 val, uint256 nextPos) {
        uint256 len = d.length;
        if (start >= len) revert InvalidCalldata();
        uint8 first = uint8(d[start]);
        if (first < 0x31 || first > 0x39) revert InvalidCalldata();

        val = uint256(first - 0x30);
        uint256 pos = start + 1;
        uint256 digits = 1;

        while (pos < len && d[pos] != '"') {
            uint8 c = uint8(d[pos]);
            if (c < 0x30 || c > 0x39) revert InvalidCalldata();
            unchecked {
                ++digits;
            }
            if (digits > maxDigits) revert InvalidCalldata();
            uint256 digit = uint256(c - 0x30);
            if (val > (maxVal - digit) / 10) revert InvalidCalldata();
            val = val * 10 + digit;
            unchecked {
                ++pos;
            }
        }
        return (val, pos);
    }

    function _safePushOrEscrow(address to, uint256 amount) private {
        (bool ok, ) = to.call{value: amount, gas: 35_000}("");
        if (!ok) {
            claimableEth[to] += amount;
        }
    }
}
