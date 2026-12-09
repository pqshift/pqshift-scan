ARG GO_VERSION=1.22
FROM golang:${GO_VERSION}-bookworm AS build
FROM node:24.4-alpine AS web
FROM eclipse-temurin:27-jre AS jre
FROM python:3.13-slim-trixie AS py
FROM ubuntu:24.04
FROM debian:trixie-slim
FROM myorg/custom:1.0
FROM golang:latest
