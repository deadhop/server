Feature: Checks
  A check is passed with a puzzle (and a little work) or with work alone,
  and a passed check lets the same customer make a few more invoices.

  Background:
    Given a shop that usually gets 10 invoices an hour
    And the shield mode is "always"

  Scenario: Work alone passes, and gives a short pass
    When a customer asks for an invoice
    Then they get a challenge
    When they answer with work
    Then they get an invoice
    And their next 2 invoices need no check
    And the one after that needs a check

  Scenario: A puzzle passes with its answer
    When a customer asks for an invoice
    And they answer the puzzle
    Then they get an invoice

  Scenario: A wrong answer gets a new challenge, never an invoice
    When a customer asks for an invoice
    And they answer the puzzle wrongly
    Then they get a new challenge marked as a retry

  Scenario: A challenge can be answered only once
    When a customer asks for an invoice
    And they answer with work
    And they send the same answer again from a new request
    Then they get a new challenge marked as a retry

  Scenario: An app that knows nothing of checks sees only "capacity"
    When an app that has not been updated asks for an invoice
    Then it sees the error "capacity"

  Scenario: Operators are never checked
    When the operator asks for an invoice
    Then they get an invoice
