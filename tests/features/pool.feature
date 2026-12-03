Feature: Address pool
  An operator may reuse a small pool of addresses, after a loud warning.
  Each address holds one open invoice at a time, and each invoice counts only
  the payments made after it took the address.

  Scenario: Address reuse needs the acknowledgement
    When the operator turns address reuse on without the acknowledgement
    Then it is refused, naming "addresses-are-public"

  Scenario: An address is reused only after its invoice is over and the grace has passed
    Given address reuse is on with 5 addresses
    And an invoice for 10000 sats was paid
    When the late-payment grace has passed
    And a new invoice for 7000 sats is made
    Then the new invoice has the same address
    And the earlier payment does not count for it

  Scenario: A very late payment to the old invoice counts for the new one
    Given address reuse is on with 5 addresses
    And an invoice for 10000 sats was paid
    When the late-payment grace has passed
    And a new invoice for 7000 sats is made
    And someone pays 7000 sats to the old invoice's address
    Then the new invoice has received 7000 sats

  Scenario: Without the pool every invoice gets a new address
    Given an invoice for 10000 sats was paid
    When the late-payment grace has passed
    And a new invoice for 7000 sats is made
    Then the new invoice has a different address
