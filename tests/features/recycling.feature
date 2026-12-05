Feature: Address recycling
  An address nobody ever paid can go to a later invoice: those of invoices
  made while the spam shield was up, after the late-payment grace, and, when
  the operator turns it on, those of every unpaid invoice after a quarantine.
  An address with any payment is never handed out again.

  Scenario: A spam invoice's address goes to a later invoice once the grace is over
    Given the shield mode is "always"
    When a customer asks for an invoice
    And they answer with work
    And that invoice expires unpaid
    And the late-payment grace has passed
    And a new invoice for 5000 sats is made
    Then the new invoice has the first invoice's address

  Scenario: A customer invoice from a calm day is not recycled by the spam rule
    When a customer asks for an invoice
    And that invoice expires unpaid
    And the late-payment grace has passed
    And a new invoice for 5000 sats is made
    Then the new invoice has a fresh address

  Scenario: With every unpaid address on, an address goes back after the grace and 7 days
    Given every unpaid address is recycled
    And an invoice for 5000 sats was made and never paid
    When the grace and 6 days have passed since it expired
    And a new invoice for 5000 sats is made
    Then the new invoice has a fresh address
    When the grace and 7 days have passed since it expired
    And a new invoice for 5000 sats is made
    Then the new invoice has the first invoice's address

  Scenario: A payment while the address waits takes it out for good
    Given every unpaid address is recycled
    And an invoice for 5000 sats was made and never paid
    When the grace and 7 days have passed since it expired
    And someone pays 5000 sats to the first invoice's address
    And the poller has looked at the chain
    And a new invoice for 5000 sats is made
    Then the new invoice has a fresh address

  Scenario: A payment to a recycled address counts for the new invoice
    Given the shield mode is "always"
    When a customer asks for an invoice
    And they answer with work
    And that invoice expires unpaid
    And the late-payment grace has passed
    And a new invoice for 20000 sats is made
    And the customer pays 20000 sats to it
    Then the new invoice has received 20000 sats
    And the address's story names the first invoice

  Scenario: While the chain cannot be reached, invoices get fresh addresses
    Given the shield mode is "always"
    When a customer asks for an invoice
    And they answer with work
    And that invoice expires unpaid
    And the late-payment grace has passed
    And the chain cannot be reached for a poll
    And a new invoice for 5000 sats is made
    Then the new invoice has a fresh address
