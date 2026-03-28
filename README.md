# Arete - network switch operating system

Arete is a basic ONIE operating system Mellanox switches.

Based on [Alpine](https://alpinelinux.org) for the operating system, and a rust based daemon for web management and config management.

## Installation

## Usage

## Project structure

* `areted` daemon for managing configuration, and running the webserver written in rust
* onie - building the base operating system
* packages - alpine packaging for `areted`, other packages, and custom kernel with mellanox drivers added
